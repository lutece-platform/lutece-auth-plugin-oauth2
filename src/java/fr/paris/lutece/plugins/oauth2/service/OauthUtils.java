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

import java.io.IOException;
import java.util.Map;

import com.fasterxml.jackson.core.JsonProcessingException;

import fr.paris.lutece.plugins.oauth2.jwt.TokenValidationException;
import fr.paris.lutece.util.http.LogFacts;
import fr.paris.lutece.util.httpaccess.HttpAccessException;
import fr.paris.lutece.util.httpaccess.InvalidResponseStatus;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.SignatureException;

/**
 * Utils for the logs of the plugin : they never hold a token, a secret, an answer of the provider or user data
 */
public class OauthUtils
{
    private static final int STATUS_BAD_REQUEST = 400;
    public static final String REASON_PROVIDER_STATUS = "PROVIDER_STATUS_";
    public static final String REASON_PROVIDER_UNREACHABLE = "PROVIDER_UNREACHABLE";
    public static final String REASON_PROVIDER_INVALID_JSON = "PROVIDER_INVALID_JSON";
    public static final String REASON_TOKEN_EXPIRED = "TOKEN_EXPIRED";
    public static final String REASON_TOKEN_SIGNATURE = "TOKEN_WRONG_SIGNATURE";
    public static final String REASON_TOKEN_MALFORMED = "TOKEN_MALFORMED";
    public static final String REASON_TOKEN_UNSUPPORTED = "TOKEN_UNSUPPORTED";
    public static final String REASON_TOKEN_REFUSED = "TOKEN_REFUSED";
    public static final String REASON_IO_ERROR = "IO_ERROR";
    public static final String REASON_UNEXPECTED = "UNEXPECTED_ERROR";

    /**
     * Gives the names of the parameters of a map, never their values
     * 
     * @param map
     *            The map
     * @return The names
     */
    public static String traceMap( Map<String, String> map )
    {
        return LogFacts.names( map.keySet( ) );
    }

    /**
     * Gives the reason of a failure as a code. The message of the exception is not used : it may quote the answer of the provider or the token.
     * 
     * @param throwable
     *            The failure
     * @return The reason code
     */
    public static String reason( Throwable throwable )
    {
        String strReason = REASON_UNEXPECTED;
        // the deepest exception that is known gives the most precise reason
        for ( Throwable t = throwable; t != null; t = t.getCause( ) )
        {
            String strKnown = knownReason( t );
            strReason = strKnown != null ? strKnown : strReason;
        }
        return strReason;
    }

    /**
     * Tells whether the code or the token of a sign-in is refused, which any visitor can cause with a value of their own. A provider that is down or that refuses
     * the site itself (status 401 or 403) is an error of the site or of the provider
     *
     * @param throwable
     *            The exception
     * @return true if the code or the token is refused
     */
    public static boolean isRefusedCode( Throwable throwable )
    {
        for ( Throwable t = throwable; t != null; t = t.getCause( ) )
        {
            if ( t instanceof InvalidResponseStatus )
            {
                return ( (InvalidResponseStatus) t ).getResponseStatus( ) == STATUS_BAD_REQUEST;
            }
        }

        return throwable instanceof TokenValidationException;
    }

    /**
     * Gives the reason of one exception, without its cause
     * 
     * @param t
     *            The exception
     * @return The reason code, null if the exception is not known
     */
    private static String knownReason( Throwable t )
    {
        if ( t instanceof TokenValidationException )
        {
            String strReason = ( (TokenValidationException) t ).getReason( );
            return strReason != null || t.getCause( ) != null ? strReason : REASON_TOKEN_REFUSED;
        }
        if ( t instanceof InvalidResponseStatus )
        {
            return REASON_PROVIDER_STATUS + ( (InvalidResponseStatus) t ).getResponseStatus( );
        }
        if ( t instanceof HttpAccessException )
        {
            return REASON_PROVIDER_UNREACHABLE;
        }
        if ( t instanceof JsonProcessingException )
        {
            return REASON_PROVIDER_INVALID_JSON;
        }
        if ( t instanceof ExpiredJwtException )
        {
            return REASON_TOKEN_EXPIRED;
        }
        if ( t instanceof SignatureException )
        {
            return REASON_TOKEN_SIGNATURE;
        }
        if ( t instanceof MalformedJwtException || t instanceof IllegalArgumentException )
        {
            return REASON_TOKEN_MALFORMED;
        }
        if ( t instanceof UnsupportedJwtException )
        {
            return REASON_TOKEN_UNSUPPORTED;
        }
        if ( t instanceof JwtException )
        {
            return REASON_TOKEN_REFUSED;
        }
        return t instanceof IOException && t.getCause( ) == null ? REASON_IO_ERROR : null;
    }
}
