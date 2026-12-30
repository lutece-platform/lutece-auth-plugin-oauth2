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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.IDToken;
import fr.paris.lutece.plugins.oauth2.business.Token;

/**
 * The refresh token to use next, after the use of a refresh token (RFC 6749, section 6)
 */
public class TokenServiceRefreshTokenKeptTest
{
    private static final String USED_REFRESH_TOKEN = "test-refresh-1";

    private final TokenService _service = new TokenService( );
    private final AuthClientConf _clientConf = new AuthClientConf( );
    private final AuthServerConf _serverConf = new AuthServerConf( );
    private HttpServer _provider;
    private String _strAnswer;

    @BeforeEach
    void startProvider( ) throws IOException
    {
        _provider = HttpServer.create( new InetSocketAddress( InetAddress.getLoopbackAddress( ), 0 ), 0 );
        _provider.createContext( "/token", exchange -> {
            exchange.getRequestBody( ).readAllBytes( );
            byte [ ] body = _strAnswer.getBytes( StandardCharsets.UTF_8 );
            exchange.getResponseHeaders( ).add( "Content-Type", "application/json" );
            exchange.sendResponseHeaders( 200, body.length );
            exchange.getResponseBody( ).write( body );
            exchange.close( );
        } );
        _provider.start( );
        _clientConf.setClientId( "test-client" );
        _clientConf.setClientSecret( "test-value" );
        _serverConf.setTokenEndpointUri( "http://localhost:" + _provider.getAddress( ).getPort( ) + "/token" );
    }

    @AfterEach
    void stopProvider( )
    {
        _provider.stop( 0 );
    }

    /**
     * The provider may give no new refresh token: the one just used stays valid and must be used the next time
     */
    @Test
    void testRefreshTokenIsKeptWhenTheProviderGivesNoNewOne( )
    {
        _strAnswer = "{\"access_token\":\"test-access-2\",\"token_type\":\"Bearer\",\"expires_in\":60}";

        Token token = _service.getTokenByRefreshToken( _clientConf, _serverConf, USED_REFRESH_TOKEN );

        assertNotNull( token );
        assertEquals( "test-access-2", token.getAccessToken( ) );
        assertEquals( USED_REFRESH_TOKEN, token.getRefreshToken( ), "the refresh token just used must be kept" );
    }

    /**
     * A new refresh token replaces the one just used
     */
    @Test
    void testNewRefreshTokenReplacesTheUsedOne( )
    {
        _strAnswer = "{\"access_token\":\"test-access-2\",\"token_type\":\"Bearer\",\"expires_in\":60,\"refresh_token\":\"test-refresh-2\"}";

        assertEquals( "test-refresh-2", _service.getTokenByRefreshToken( _clientConf, _serverConf, USED_REFRESH_TOKEN ).getRefreshToken( ) );
    }

    /**
     * The ID token of the sign-in is kept, text and verified content: the identifier of the user may be its subject
     */
    @Test
    void testIdTokenOfTheSignInIsKept( )
    {
        TokenService service = newServiceOfTheProvider( );
        IDToken idToken = new IDToken( );
        idToken.setSubject( "test-subject" );
        Token previousToken = new Token( );
        previousToken.setRefreshToken( USED_REFRESH_TOKEN );
        previousToken.setIdTokenString( "test-id-1" );
        previousToken.setIdToken( idToken );

        _strAnswer = "{\"access_token\":\"test-access-2\",\"token_type\":\"Bearer\",\"expires_in\":60}";
        Token token = service.getTokenByRefreshToken( previousToken );

        assertEquals( "test-access-2", token.getAccessToken( ) );
        assertEquals( USED_REFRESH_TOKEN, token.getRefreshToken( ) );
        assertEquals( "test-id-1", token.getIdTokenString( ) );
        assertSame( idToken, token.getIdToken( ) );

        _strAnswer = "{\"access_token\":\"test-access-3\",\"token_type\":\"Bearer\",\"expires_in\":60,\"id_token\":\"test-id-2\"}";
        token = service.getTokenByRefreshToken( token );

        assertEquals( "test-id-2", token.getIdTokenString( ) );
        assertSame( idToken, token.getIdToken( ) );

        _strAnswer = "{\"error\":\"invalid_grant\"}";
        assertNull( service.getTokenByRefreshToken( token ) );
    }

    /**
     * The access token is required in the answer (RFC 6749, section 5.1)
     */
    @Test
    void testAnswerWithoutAccessTokenIsRefused( )
    {
        for ( String strAnswer : new String [ ] { "{\"token_type\":\"Bearer\"}", "{\"access_token\":null}", "{\"access_token\":\"\"}", "{}", "not json" } )
        {
            _strAnswer = strAnswer;

            assertNull( _service.getTokenByRefreshToken( _clientConf, _serverConf, USED_REFRESH_TOKEN ), strAnswer );
            assertFalse( _service.validateRefreshToken( _clientConf, _serverConf, USED_REFRESH_TOKEN ), strAnswer );
        }
    }

    private TokenService newServiceOfTheProvider( )
    {
        // the client and the server of the configuration are not the subject
        return new TokenService( )
        {
            @Override
            protected Token requestToken( String strRefreshToken ) throws NoFreeConnectionException
            {
                return requestToken( _clientConf, _serverConf, strRefreshToken );
            }
        };
    }
}
