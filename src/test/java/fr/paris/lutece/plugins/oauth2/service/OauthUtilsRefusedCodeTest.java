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
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.oauth2.jwt.TokenValidationException;
import fr.paris.lutece.util.httpaccess.HttpAccessException;
import fr.paris.lutece.util.httpaccess.InvalidResponseStatus;
import io.jsonwebtoken.JwtException;

/**
 * What a visitor can cause is a refusal, what the site or the provider causes is an error
 */
public class OauthUtilsRefusedCodeTest
{
    @Test
    public void testAnswerOfTheTokenEndpoint( )
    {
        assertTrue( OauthUtils.isRefusedCode( status( 400, "{\"error\":\"invalid_grant\"}" ) ) );
        assertTrue( OauthUtils.isRefusedCode( status( 400, "" ) ) );
        assertFalse( OauthUtils.isRefusedCode( status( 400, "{\"error\":\"invalid_client\"}" ) ) );
        assertFalse( OauthUtils.isRefusedCode( status( 401, "{\"error\":\"invalid_client\"}" ) ) );
        assertFalse( OauthUtils.isRefusedCode( status( 503, "" ) ) );
        assertFalse( OauthUtils.isRefusedCode( new HttpAccessException( "down", null ) ) );
        assertEquals( "PROVIDER_STATUS_400_invalid_client", OauthUtils.reason( status( 400, "{\"error\":\"invalid_client\"}" ) ) );
        assertEquals( "PROVIDER_STATUS_400", OauthUtils.reason( status( 400, "{\"error\":\"typed by someone\"}" ) ) );
    }

    @Test
    public void testCheckOfTheToken( )
    {
        assertTrue( OauthUtils.isRefusedCode( new TokenValidationException( "nonce" ).withReason( "NONCE_MISMATCH" ) ) );
        assertTrue( OauthUtils.isRefusedCode( new TokenValidationException( "refused", new JwtException( "refused" ) ) ) );
        assertFalse( OauthUtils.isRefusedCode( new TokenValidationException( "secret" ).withReason( "CLIENT_SECRET_ABSENT" ) ) );
        assertFalse( OauthUtils.isRefusedCode( new TokenValidationException( "algorithm" ).withReason( "TOKEN_ALGORITHM_REFUSED" ) ) );
        // the keys of the provider cannot be read
        assertFalse( OauthUtils.isRefusedCode( new TokenValidationException( "keys", new JwtException( "keys", new HttpAccessException( "down", null ) ) ) ) );
        assertFalse( OauthUtils.isRefusedCode( new TokenValidationException( "keys", new JwtException( "keys", status( 400, "" ) ) ) ) );
    }

    @Test
    public void testWhatTheVisitorSees( )
    {
        assertEquals( "PROVIDER_STATUS_400", OauthUtils.reasonForVisitor( "PROVIDER_STATUS_400_invalid_client" ) );
        assertEquals( "PROVIDER_STATUS_400", OauthUtils.reasonForVisitor( "PROVIDER_STATUS_400" ) );
        assertEquals( "NONCE_MISMATCH", OauthUtils.reasonForVisitor( "NONCE_MISMATCH" ) );
        assertTrue( OauthUtils.isAlreadyLogged( "ERROR_RETRIEVING_TOKEN_NONCE_MISMATCH" ) );
        assertFalse( OauthUtils.isAlreadyLogged( "access_denied" ) );
        assertFalse( OauthUtils.isAlreadyLogged( null ) );
    }

    private static InvalidResponseStatus status( int nStatus, String strBody )
    {
        return new InvalidResponseStatus( "status", nStatus, strBody, null );
    }
}
