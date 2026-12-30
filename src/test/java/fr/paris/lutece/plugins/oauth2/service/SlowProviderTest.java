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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.dataclient.LogUserInfoDataClient;
import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.util.httpaccess.HttpAccess;
import fr.paris.lutece.util.httpaccess.HttpAccessException;

/**
 * A provider that answers slowly, or that asks to come back later
 */
public class SlowProviderTest
{
    private static final String TOKEN = "{\"access_token\":\"test-access\",\"token_type\":\"Bearer\",\"expires_in\":300}";

    private final AtomicInteger _nCalls = new AtomicInteger( );
    private HttpServer _provider;

    @BeforeEach
    void startProvider( ) throws IOException
    {
        _provider = HttpServer.create( new InetSocketAddress( InetAddress.getLoopbackAddress( ), 0 ), 0 );
        _provider.createContext( "/later", exchange -> {
            _nCalls.incrementAndGet( );
            exchange.getResponseHeaders( ).add( "Retry-After", "20" );
            exchange.sendResponseHeaders( 503, -1 );
            exchange.close( );
        } );
        _provider.createContext( "/slow", exchange -> answer( exchange, 2200 ) );
        _provider.createContext( "/fast", exchange -> answer( exchange, 0 ) );
        _provider.createContext( "/silent", exchange -> answer( exchange, 7000 ) );
        _provider.setExecutor( java.util.concurrent.Executors.newCachedThreadPool( ) );
        _provider.start( );
    }

    @AfterEach
    void stopProvider( )
    {
        _provider.stop( 0 );
    }

    /**
     * The configuration and the keys of an OpenID Connect server: the page does not wait for the time asked by the provider
     */
    @Test
    void testRetryAfterIsNotWaitedFor( )
    {
        HttpAccess httpAccess = new HttpAccess( new CachingHttpAccessService( RenewalHttpAccessService.getConfiguration( ) ) );

        assertTimeoutPreemptively( Duration.ofSeconds( 9 ), ( ) -> assertThrows( HttpAccessException.class, ( ) -> httpAccess.doGet( url( "/later" ) ) ) );
        assertEquals( 1, _nCalls.get( ) );
    }

    @Test
    void testSlowAnswerIsWrittenOnce( )
    {
        SlowCallLog.SLOW_CALLS.end( SlowCallLog.TOKEN );
        SlowCallLog.SLOW_CALLS.end( SlowCallLog.USERINFO );
        try ( LogLines log = new LogLines( Constants.LOGGER_OAUTH2 ) )
        {
            for ( String strPath : new String [ ] { "/fast", "/slow", "/slow" } )
            {
                assertNotNull( refresh( strPath ) );
                assertNotNull( userInfo( strPath ) );
            }

            assertEquals( 2, log.get( ).size( ), log.get( ).toString( ) );
            assertTrue( log.get( ).get( 0 ).matches( "WARN .* 2\\d\\d\\d ms .*\\(token\\)" ), log.get( ).toString( ) );
            assertTrue( log.get( ).get( 1 ).matches( "WARN .* 2\\d\\d\\d ms .*\\(userinfo\\)" ), log.get( ).toString( ) );
        }
    }

    /**
     * No connection and no answer are two causes, each written once
     */
    @Test
    void testCauseOfAUserInfoFailure( )
    {
        try ( LogLines log = new LogLines( Constants.LOGGER_OAUTH2 ) )
        {
            LogUserInfoDataClient client = client( "/silent" );
            client.getDataAgain( token( ) );
            client.setDataServerUri( "http://localhost:1/userinfo" );
            client.getDataAgain( token( ) );
            client.getDataAgain( token( ) );

            List<String> listLines = log.get( );
            assertEquals( 2, listLines.size( ), listLines.toString( ) );
            assertTrue( listLines.get( 0 ).contains( "SocketTimeoutException" ), listLines.toString( ) );
            assertTrue( listLines.get( 1 ).contains( "ConnectException" ) || listLines.get( 1 ).contains( "HttpHostConnectException" ), listLines.toString( ) );
        }
    }

    private void answer( HttpExchange exchange, long lWaitMs ) throws IOException
    {
        exchange.getRequestBody( ).readAllBytes( );
        try
        {
            Thread.sleep( lWaitMs );
        }
        catch( InterruptedException e )
        {
            Thread.currentThread( ).interrupt( );
        }
        byte [ ] body = TOKEN.getBytes( StandardCharsets.UTF_8 );
        exchange.sendResponseHeaders( 200, body.length );
        exchange.getResponseBody( ).write( body );
        exchange.close( );
    }

    private String userInfo( String strPath )
    {
        return client( strPath ).getDataAgain( token( ) );
    }

    private LogUserInfoDataClient client( String strPath )
    {
        LogUserInfoDataClient client = new LogUserInfoDataClient( );
        client.setName( "slow-provider-test" );
        client.setDataServerUri( url( strPath ) );
        return client;
    }

    private static Token token( )
    {
        Token token = new Token( );
        token.setAccessToken( "test-access" );
        return token;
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
