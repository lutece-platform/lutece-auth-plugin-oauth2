/*
 * Copyright (c) 2002-2021, City of Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.plugins.oauth2.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.dataclient.LogUserInfoDataClient;
import fr.paris.lutece.util.httpaccess.HttpClientConfiguration;

/**
 * The calls made while a user waits for a page: limited time, sent once
 */
public class RenewalHttpAccessServiceTest
{
    // more than the time to connect and the time to answer, less than two tries
    private static final Duration LIMIT = Duration.ofSeconds( 9 );

    private static final String PER_HOST = "httpAccess.connectionPoolMaxConnectionsPerHost";
    private static final String TOTAL = "httpAccess.connectionPoolMaxTotalConnections";

    private final CountDownLatch _end = new CountDownLatch( 1 );
    private final AtomicInteger _nCalls = new AtomicInteger( );
    private final ExecutorService _executor = Executors.newCachedThreadPool( );
    private HttpServer _provider;

    @BeforeEach
    void startProvider( ) throws IOException
    {
        _provider = HttpServer.create( new InetSocketAddress( InetAddress.getLoopbackAddress( ), 0 ), 0 );
        _provider.setExecutor( _executor );
        _provider.createContext( "/silent", exchange -> {
            _nCalls.incrementAndGet( );
            try
            {
                _end.await( );
            }
            catch( InterruptedException e )
            {
                Thread.currentThread( ).interrupt( );
            }
        } );
        for ( int nStatus : new int [ ] { 429, 503 } )
        {
            _provider.createContext( "/" + nStatus, exchange -> {
                _nCalls.incrementAndGet( );
                exchange.getRequestBody( ).readAllBytes( );
                exchange.sendResponseHeaders( nStatus, -1 );
                exchange.close( );
            } );
        }
        _provider.start( );
    }

    @AfterEach
    void stopProvider( )
    {
        System.clearProperty( "httpAccess.connectionTimeout" );
        System.clearProperty( "httpAccess.socketTimeout" );
        System.clearProperty( PER_HOST );
        System.clearProperty( TOTAL );
        System.clearProperty( RenewalHttpAccessService.PROPERTY_CONNECTIONS_PER_HOST );
        System.clearProperty( RenewalHttpAccessService.PROPERTY_CONNECTIONS );
        _end.countDown( );
        _provider.stop( 0 );
        _executor.shutdownNow( );
    }

    @Test
    void testSilentProvider( )
    {
        assertNull( assertTimeoutPreemptively( LIMIT, ( ) -> refresh( "/silent" ) ) );
        assertEquals( 1, _nCalls.get( ) );
    }

    /**
     * More users than connections, and a provider that never answers: the last ones do not wait for the end of the calls of the first ones
     */
    @Test
    void testMoreUsersThanConnections( ) throws Exception
    {
        int nUsers = RenewalHttpAccessService.CONNECTIONS_PER_HOST + 10;
        ExecutorService users = Executors.newFixedThreadPool( nUsers );
        try
        {
            List<Callable<Long>> listCalls = Collections.nCopies( nUsers, ( ) -> {
                long lStart = System.nanoTime( );
                assertNull( refresh( "/silent" ) );
                return TimeUnit.NANOSECONDS.toMillis( System.nanoTime( ) - lStart );
            } );
            long lLongest = 0;
            for ( Future<Long> call : users.invokeAll( listCalls ) )
            {
                lLongest = Math.max( lLongest, call.get( ) );
            }

            assertTrue( lLongest < LIMIT.toMillis( ), "longest call: " + lLongest + " ms" );
            assertEquals( RenewalHttpAccessService.CONNECTIONS_PER_HOST, _nCalls.get( ) );
        }
        finally
        {
            users.shutdownNow( );
        }
    }

    @Test
    void testSilentDataServer( )
    {
        LogUserInfoDataClient client = new LogUserInfoDataClient( );
        client.setDataServerUri( url( "/silent" ) );
        Token token = new Token( );
        token.setAccessToken( "test-access" );

        assertNull( assertTimeoutPreemptively( LIMIT, ( ) -> client.getDataAgain( token ) ) );
    }

    /**
     * A refresh token may be accepted once only: the same request is not sent again
     */
    @Test
    void testRefusedCallIsNotSentAgain( )
    {
        assertNull( refresh( "/429" ) );
        assertEquals( 1, _nCalls.get( ) );
        assertNull( refresh( "/503" ) );
        assertEquals( 2, _nCalls.get( ) );
    }

    @Test
    void testConfigurationOfTheSite( )
    {
        HttpClientConfiguration configuration = RenewalHttpAccessService.getConfiguration( );
        assertEquals( RenewalHttpAccessService.CONNECTION_TIMEOUT, configuration.getConnectionTimeout( ) );
        assertEquals( RenewalHttpAccessService.SOCKET_TIMEOUT, configuration.getSocketTimeout( ) );
        assertEquals( RenewalHttpAccessService.CONNECTION_REQUEST_TIMEOUT, configuration.getConnectionRequestTimeout( ) );
        assertEquals( RenewalHttpAccessService.CONNECTIONS_PER_HOST, configuration.getConnectionPoolMaxConnectionPerHost( ) );
        assertEquals( RenewalHttpAccessService.CONNECTIONS, configuration.getConnectionPoolMaxTotalConnection( ) );

        System.setProperty( "httpAccess.connectionTimeout", "1000" );
        System.setProperty( "httpAccess.socketTimeout", "20000" );
        configuration = RenewalHttpAccessService.getConfiguration( );
        assertEquals( 1000, configuration.getConnectionTimeout( ) );
        assertEquals( 20000, configuration.getSocketTimeout( ) );

        System.setProperty( PER_HOST, "80" );
        System.setProperty( TOTAL, "10" );
        configuration = RenewalHttpAccessService.getConfiguration( );
        assertEquals( 80, configuration.getConnectionPoolMaxConnectionPerHost( ) );
        assertEquals( RenewalHttpAccessService.CONNECTIONS, configuration.getConnectionPoolMaxTotalConnection( ) );

        System.setProperty( RenewalHttpAccessService.PROPERTY_CONNECTIONS_PER_HOST, "10" );
        System.setProperty( RenewalHttpAccessService.PROPERTY_CONNECTIONS, "300" );
        configuration = RenewalHttpAccessService.getConfiguration( );
        assertEquals( 10, configuration.getConnectionPoolMaxConnectionPerHost( ) );
        assertEquals( 300, configuration.getConnectionPoolMaxTotalConnection( ) );

        System.setProperty( RenewalHttpAccessService.PROPERTY_CONNECTIONS_PER_HOST, "many" );
        assertEquals( 80, RenewalHttpAccessService.getConfiguration( ).getConnectionPoolMaxConnectionPerHost( ) );
    }

    private Token refresh( String strPath )
    {
        AuthClientConf client = new AuthClientConf( );
        client.setClientId( "test-client" );
        client.setClientSecret( "test-value" );
        AuthServerConf server = new AuthServerConf( );
        server.setTokenEndpointUri( url( strPath ) );
        return new TokenService( ).getTokenByRefreshToken( client, server, "test-refresh" );
    }

    private String url( String strPath )
    {
        return "http://localhost:" + _provider.getAddress( ).getPort( ) + strPath;
    }
}
