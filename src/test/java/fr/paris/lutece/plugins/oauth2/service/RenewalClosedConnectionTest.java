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
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;

/**
 * A connection kept in the pool, and closed by the provider without a word in its last answer
 */
public class RenewalClosedConnectionTest
{
    private static final Pattern LENGTH = Pattern.compile( "(?i)content-length: *(\\d+)" );
    private static final String TOKEN = "{\"access_token\":\"test-access\",\"token_type\":\"Bearer\",\"expires_in\":300}";

    private final AtomicInteger _nConnections = new AtomicInteger( );
    private final AtomicInteger _nRequests = new AtomicInteger( );
    private final ExecutorService _executor = Executors.newCachedThreadPool( );
    private ServerSocket _provider;
    // time between the answer and the end of the connection, or -1 to keep the connection
    private volatile int _nCloseAfterMs = -1;
    // the request read, then the connection closed without an answer
    private volatile int _nRequestWithoutAnswer;

    @BeforeEach
    void startProvider( ) throws IOException
    {
        _provider = new ServerSocket( 0, 50, InetAddress.getLoopbackAddress( ) );
        _executor.submit( ( ) -> {
            while ( true )
            {
                Socket socket = _provider.accept( );
                _nConnections.incrementAndGet( );
                _executor.submit( ( ) -> {
                    serve( socket );
                    return null;
                } );
            }
        } );
    }

    @AfterEach
    void stopProvider( ) throws IOException
    {
        _provider.close( );
        _executor.shutdownNow( );
    }

    @Test
    void testConnectionIsUsedAgain( )
    {
        assertNotNull( refresh( ) );
        assertNotNull( refresh( ) );
        assertEquals( 1, _nConnections.get( ) );
    }

    @Test
    void testConnectionClosedJustAfterTheAnswer( ) throws Exception
    {
        _nCloseAfterMs = 0;
        assertNotNull( refresh( ) );
        Thread.sleep( 300 );
        assertNotNull( refresh( ), "the session would be ended" );
        assertEquals( 2, _nRequests.get( ) );
    }

    @Test
    void testConnectionClosedDuringAPause( ) throws Exception
    {
        _nCloseAfterMs = 1000;
        assertNotNull( refresh( ) );
        Thread.sleep( 3000 );
        assertNotNull( refresh( ), "the session would be ended" );
        assertEquals( 2, _nRequests.get( ) );
    }

    /**
     * The provider got the refresh token, then closed the connection: the token may be used, it is not sent again
     */
    @Test
    void testRequestReceivedIsNotSentAgain( )
    {
        _nRequestWithoutAnswer = 2;
        assertNotNull( refresh( ) );
        assertNull( refresh( ) );
        assertEquals( 2, _nRequests.get( ) );
    }

    private void serve( Socket socket ) throws IOException, InterruptedException
    {
        try ( socket )
        {
            while ( readRequest( socket.getInputStream( ) ) )
            {
                if ( _nRequests.incrementAndGet( ) == _nRequestWithoutAnswer )
                {
                    return;
                }
                socket.getOutputStream( ).write( ( "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + TOKEN.length( ) + "\r\n\r\n" + TOKEN )
                        .getBytes( StandardCharsets.US_ASCII ) );
                if ( _nCloseAfterMs >= 0 )
                {
                    Thread.sleep( _nCloseAfterMs );
                    return;
                }
            }
        }
    }

    private static boolean readRequest( InputStream input ) throws IOException
    {
        StringBuilder headers = new StringBuilder( );
        while ( headers.indexOf( "\r\n\r\n" ) < 0 )
        {
            int nByte = input.read( );
            if ( nByte < 0 )
            {
                return false;
            }
            headers.append( (char) nByte );
        }
        Matcher matcher = LENGTH.matcher( headers );
        input.readNBytes( matcher.find( ) ? Integer.parseInt( matcher.group( 1 ) ) : 0 );
        return true;
    }

    private Token refresh( )
    {
        AuthClientConf client = new AuthClientConf( );
        client.setClientId( "test-client" );
        client.setClientSecret( "test-value" );
        AuthServerConf server = new AuthServerConf( );
        server.setTokenEndpointUri( "http://localhost:" + _provider.getLocalPort( ) + "/token" );
        return new TokenService( ).getTokenByRefreshToken( client, server, "test-refresh" );
    }
}
