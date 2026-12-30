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
package fr.paris.lutece.plugins.oauth2.dataclient;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.jwt.JWTParser;
import fr.paris.lutece.util.httpaccess.HttpAccess;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * What a data client does with the answer is also done when the data is retrieved again
 */
public class DataAgainTest
{
    private HttpServer _provider;

    @BeforeEach
    void startProvider( ) throws Exception
    {
        _provider = HttpServer.create( new InetSocketAddress( InetAddress.getLoopbackAddress( ), 0 ), 0 );
        _provider.createContext( "/userinfo", exchange -> {
            byte [ ] answer = "raw".getBytes( StandardCharsets.UTF_8 );
            exchange.sendResponseHeaders( 200, answer.length );
            exchange.getResponseBody( ).write( answer );
            exchange.close( );
        } );
        _provider.start( );
    }

    @AfterEach
    void stopProvider( )
    {
        _provider.stop( 0 );
    }

    @Test
    void testClientOfASite( )
    {
        AbstractDataClient client = new LogUserInfoDataClient( )
        {
            private static final long serialVersionUID = 1L;

            @Override
            protected String getData( Token token, HttpAccess httpAccess )
            {
                return "site " + super.getData( token, httpAccess );
            }
        };

        assertBoth( client, "site raw" );
    }

    @Test
    void testJwtClient( )
    {
        AbstractJWTDataClient client = new AbstractJWTDataClient( )
        {
            private static final long serialVersionUID = 1L;

            @Override
            public void handleToken( Token token, HttpServletRequest request, HttpServletResponse response )
            {
                // not used
            }
        };
        client.setJWTParser( new JWTParser( )
        {
            @Override
            public void parseJWT( Token token, AuthClientConf clientConfig, AuthServerConf serverConfig, String strStoredNonce )
            {
                // not used
            }

            @Override
            public String parseJWT( String strJwt, AuthClientConf clientConfig, AuthServerConf serverConfig )
            {
                return "checked " + strJwt;
            }
        } );

        assertBoth( client, "checked raw" );
    }

    private void assertBoth( AbstractDataClient client, String strExpected )
    {
        client.setDataServerUri( "http://localhost:" + _provider.getAddress( ).getPort( ) + "/userinfo" );
        Token token = new Token( );
        token.setAccessToken( "test-access" );

        assertEquals( strExpected, client.getData( token ) );
        assertEquals( strExpected, client.getDataAgain( token ) );
    }
}
