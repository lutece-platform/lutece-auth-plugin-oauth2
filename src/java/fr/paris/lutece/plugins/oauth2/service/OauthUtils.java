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

import fr.paris.lutece.plugins.oauth2.web.Constants;
import java.util.regex.Pattern;
import org.apache.hc.core5.http.ConnectionRequestTimeoutException;
import org.apache.commons.lang3.StringUtils;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Set;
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
    private static final Pattern PATTERN_STATUS_DETAIL = Pattern.compile( "^(PROVIDER_STATUS_\\d+)_.*$" );
    private static final ObjectMapper MAPPER = new ObjectMapper( );
    private static final String FIELD_ERROR = "error";
    private static final Set<String> CONFIGURATION_ERRORS = Set.of( "invalid_client", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "invalid_request" );
    private static final Set<String> CONFIGURATION_REASONS = Set.of( "CLIENT_SECRET_ABSENT", "CLIENT_SECRET_TOO_SHORT", "TOKEN_ALGORITHM_REFUSED" );
    public static final String REASON_PROVIDER_STATUS = "PROVIDER_STATUS_";
    public static final String REASON_PROVIDER_UNREACHABLE = "PROVIDER_UNREACHABLE";
    /** All the connections of the HTTP client of this instance are used: the provider was not called */
    public static final String REASON_NO_FREE_CONNECTION = "NO_FREE_CONNECTION";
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
        boolean bToken = throwable instanceof TokenValidationException;

        if ( bToken && CONFIGURATION_REASONS.contains( StringUtils.defaultString( ( (TokenValidationException) throwable ).getReason( ) ) ) )
        {
            return false;
        }

        for ( Throwable t = throwable; t != null; t = t.getCause( ) )
        {
            if ( t instanceof HttpAccessException )
            {
                // while a token is checked, the only call is the one that reads the keys of the provider: no visitor causes its failure
                return !bToken && t instanceof InvalidResponseStatus && ( (InvalidResponseStatus) t ).getResponseStatus( ) == STATUS_BAD_REQUEST
                        && !isConfigurationError( providerError( ( (InvalidResponseStatus) t ).getResponseBody( ) ) );
            }
        }

        return bToken;
    }

    /**
     * Gives the reason of a failure for the page shown to the visitor: without the error of the configuration of the site, that the log gives
     *
     * @param strReason
     *            The reason, see {@link #reason(Throwable)}
     * @return The reason to show
     */
    public static String reasonForVisitor( String strReason )
    {
        return PATTERN_STATUS_DETAIL.matcher( strReason ).replaceFirst( "$1" );
    }

    /**
     * Tells whether an error given to a data client is one of this plugin, already written where it happened: it must not give a second line
     *
     * @param strError
     *            The error, or null
     * @return false for the error that the provider gives in the callback
     */
    public static boolean isAlreadyLogged( String strError )
    {
        return strError != null && ( strError.startsWith( Constants.ERROR_TYPE_RETRIEVING_TOKEN ) || strError.equals( Constants.ERROR_TYPE_RETRIEVING_AUTHORIZATION_CODE )
                || strError.equals( Constants.ERROR_TYPE_RETRIEVING_USER_INFO ) );
    }

    /**
     * Tells whether an error of the token endpoint comes from the configuration of the site, and not from the code or the token of a visitor
     *
     * @param strError
     *            The error, see {@link #providerError(String)}
     * @return true for an error of the client, of the grant type or of the scope
     */
    public static boolean isConfigurationError( String strError )
    {
        return CONFIGURATION_ERRORS.contains( strError );
    }

    /**
     * Reads the error of an answer of the token endpoint (RFC 6749, 5.2). It comes from the provider: it is compared, or written only when
     * {@link #isConfigurationError(String)} is true
     *
     * @param strBody
     *            The body of the answer
     * @return The error, empty when there is none or when the body is not JSON
     */
    public static String providerError( String strBody )
    {
        try
        {
            return StringUtils.isBlank( strBody ) ? StringUtils.EMPTY : MAPPER.readTree( strBody ).path( FIELD_ERROR ).asText( );
        }
        catch( JsonProcessingException e )
        {
            // not the answer of a token endpoint: the status tells the failure
            return StringUtils.EMPTY;
        }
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
            String strError = providerError( ( (InvalidResponseStatus) t ).getResponseBody( ) );
            return REASON_PROVIDER_STATUS + ( (InvalidResponseStatus) t ).getResponseStatus( ) + ( isConfigurationError( strError ) ? "_" + strError : "" );
        }
        if ( t instanceof ConnectionRequestTimeoutException )
        {
            return REASON_NO_FREE_CONNECTION;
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
