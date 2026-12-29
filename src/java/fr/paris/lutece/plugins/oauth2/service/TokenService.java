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
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpSession;

import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.LogManager;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.jwt.JWTParser;
import fr.paris.lutece.plugins.oauth2.jwt.TokenValidationException;
import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.portal.service.util.RepeatedErrorLog;
import fr.paris.lutece.util.httpaccess.HttpAccess;
import fr.paris.lutece.util.httpaccess.HttpAccessException;
import fr.paris.lutece.util.httpaccess.InvalidResponseStatus;
import fr.paris.lutece.util.http.LogFacts;

/**
 * TokenService
 */
@ApplicationScoped
public class TokenService
{
    @Inject
    @Named( BEAN_AUTH_CLIENT_CONF )
    private AuthClientConf _defaultClientConfig;
    
    @Inject
    @Named( BEAN_AUTH_SERVER_CONF )
    private AuthServerConf _defaultauthServerConfig;

   private static final Logger _logger = LogManager.getLogger(Constants.LOGGER_OAUTH2);
    private static final RepeatedErrorLog REPEATED_ERRORS = new RepeatedErrorLog( _logger );
    private static final String KEY_REFRESH = "oauth2.refreshToken.";
    private static final String KEY_OUTAGE = KEY_REFRESH + "outage";
    private static final Set<String> CURRENT_KEYS = ConcurrentHashMap.newKeySet( );
    private static final ObjectMapper MAPPER = new ObjectMapper( );

    // Errors of the token endpoint (RFC 6749, section 5.2)
    private static final String FIELD_ERROR = "error";
    private static final String ERROR_INVALID_GRANT = "invalid_grant";
    private static final Set<String> CONFIGURATION_ERRORS = Set.of( "invalid_client", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "invalid_request" );
    private static final int HTTP_BAD_REQUEST = 400;
    private static final Set<Integer> GATEWAY_STATUS = Set.of( 502, 503, 504 );

    private static final String BEAN_AUTH_CLIENT_CONF = "oauth2.client";
    private static final String BEAN_AUTH_SERVER_CONF = "oauth2.server";

    /**
     * Default constructor for CDI
     */
    public TokenService( )
    {
        // CDI will inject dependencies
    }

    /**
     * Retrieve a token using an authorization code
     * 
     * @param strAuthorizationCode
     *            The authorization code
     * @param session
     *            The HTTP session
     * @return The token
     * @throws IOException
     *             if an error occurs
     * @throws HttpAccessException
     *             if an error occurs
     * @throws TokenValidationException
     *             If the token validation failed
     */
    public Token getToken( String strAuthorizationCode, HttpSession session, JWTParser jWTParser, String strStoredNonce )
            throws IOException, HttpAccessException, TokenValidationException
    {

        return getToken( null, _defaultClientConfig, _defaultauthServerConfig, strAuthorizationCode, session, jWTParser, strStoredNonce,null );
    }

    /**
     * Retrieve a token using an authorization code
     * 
     * @param the
     *            strRedirectUri
     * @param strAuthorizationCode
     *            The authorization code
     * @param session
     *            The HTTP session
     * @return The token
     * @throws IOException
     *             if an error occurs
     * @throws HttpAccessException
     *             if an error occurs
     * @throws TokenValidationException
     *             If the token validation failed
     */
    public Token getToken( String strRedirectUri, AuthClientConf clientConfig, AuthServerConf authServerConf, String strAuthorizationCode, HttpSession session,
            JWTParser jWTParser, String strStoredNonce,String strCodeVerifier ) throws IOException, HttpAccessException, TokenValidationException
    {

        Token token = null;
        if ( strRedirectUri == null )
        {
            strRedirectUri = clientConfig.getRedirectUri( );
        }
        Map<String, String> mapParameters = new ConcurrentHashMap<String, String>( );
        mapParameters.put( Constants.PARAMETER_GRANT_TYPE, Constants.GRANT_TYPE_AUTHORIZATION_CODE );
        mapParameters.put( Constants.PARAMETER_CODE, strAuthorizationCode );
        mapParameters.put( Constants.PARAMETER_CLIENT_ID, clientConfig.getClientId( ) );
        if(!clientConfig.isPublic())
        {
        	mapParameters.put( Constants.PARAMETER_CLIENT_SECRET, clientConfig.getClientSecret( ) );
        }
        
        if( clientConfig.isPkce())
        {
        	mapParameters.put( Constants.PARAMETER_CODE_VERIFIER, strCodeVerifier );
        }
        
        if ( strRedirectUri != null )
        {
            mapParameters.put( Constants.PARAMETER_REDIRECT_URI, strRedirectUri );
        }

        HttpAccess httpAccess = new HttpAccess( );
        String strUrl = authServerConf.getTokenEndpointUri( );

        _logger.debug( "Get token: POST {} parameters: {}", ( ) -> LogFacts.pathWithoutQuery( strUrl ), ( ) -> OauthUtils.traceMap( mapParameters ) );

        Instant tokenCreationTime = Instant.now( ); // record the creation time before the request to account for the round trip time
        String strResponse = httpAccess.doPost( strUrl, mapParameters );
        _logger.debug( "Get token: the provider answered, body {}", ( ) -> LogFacts.length( strResponse ) );

        if ( !StringUtils.isEmpty( strResponse ) )
        {
            token = parse( strResponse, tokenCreationTime, clientConfig, authServerConf, jWTParser, strStoredNonce );
        }
        return token;
    }

    /**
     *
     * Validate refresh token
     * 
     * @param clientConfig
     *            ClientConf
     * @param authServerConf
     *            AutConf
     * @param strRefreshToken
     *            refreshToken
     * @return true if the refresh token is already good
     *
     */
    public boolean validateRefreshToken( String strRefreshToken )
    {

        return validateRefreshToken( _defaultClientConfig, _defaultauthServerConfig, strRefreshToken );
    }

    /**
     *
     * Validate refresh token
     * 
     * @param clientConfig
     *            ClientConf
     * @param authServerConf
     *            AutConf
     * @param strRefreshToken
     *            refreshToken
     * @return true if the refresh token is already good
     *
     */
    public boolean validateRefreshToken( AuthClientConf clientConfig, AuthServerConf authServerConf, String strRefreshToken )
    {

        Map<String, String> mapParameters = new ConcurrentHashMap<String, String>( );
        Map<String, String> mapResponseHeader = new ConcurrentHashMap<String, String>( );
        mapParameters.put( Constants.PARAMETER_GRANT_TYPE, Constants.GRANT_TYPE_REFRESH_TOKEN );
        mapParameters.put( Constants.PARAMETER_REFRESH_TOKEN, strRefreshToken );
        mapParameters.put( Constants.PARAMETER_CLIENT_ID, clientConfig.getClientId( ) );
        mapParameters.put( Constants.PARAMETER_CLIENT_SECRET, clientConfig.getClientSecret( ) );
        HttpAccess httpAccess = new HttpAccess( );
        String strUrl = authServerConf.getTokenEndpointUri( );

        _logger.debug( "Validate refresh token: POST {} parameters: {}", ( ) -> LogFacts.pathWithoutQuery( strUrl ), ( ) -> OauthUtils.traceMap( mapParameters ) );

        try
        {
            String strResponse = httpAccess.doPost( strUrl, mapParameters, null, null, mapResponseHeader );
            if ( isRefreshAccepted( strResponse ) )
            {
                return true;
            }
        }
        catch( HttpAccessException e )
        {
            refreshFailed( e );
        }

        return false;
    }

    /**
     *
     * Get new Token using refresh token
     * 
     * @param clientConfig
     *            ClientConf
     * @param authServerConf
     *            AutConf
     * @param strRefreshToken
     *            refreshToken
     * @return true if the refresh token is already good
     *
     */
    public Token getTokenByRefreshToken( String strRefreshToken )
    {
        return getTokenByRefreshToken( _defaultClientConfig, _defaultauthServerConfig, strRefreshToken );
    }

    /**
     *
     * Get new Token using refresh token
     * 
     * @param clientConfig
     *            ClientConf
     * @param authServerConf
     *            AutConf
     * @param strRefreshToken
     *            refreshToken
     * @return true if the refresh token is already good
     *
     */
    public Token getTokenByRefreshToken( AuthClientConf clientConfig, AuthServerConf authServerConf, String strRefreshToken )
    {

        Map<String, String> mapParameters = new ConcurrentHashMap<String, String>( );
        Map<String, String> mapResponseHeader = new ConcurrentHashMap<String, String>( );
        mapParameters.put( Constants.PARAMETER_GRANT_TYPE, Constants.GRANT_TYPE_REFRESH_TOKEN );
        mapParameters.put( Constants.PARAMETER_REFRESH_TOKEN, strRefreshToken );
        mapParameters.put( Constants.PARAMETER_CLIENT_ID, clientConfig.getClientId( ) );
        mapParameters.put( Constants.PARAMETER_CLIENT_SECRET, clientConfig.getClientSecret( ) );
        Token newToken = null;
        HttpAccess httpAccess = new HttpAccess( );
        String strUrl = authServerConf.getTokenEndpointUri( );

        _logger.debug( "Get token by refresh token: POST {} parameters: {}", ( ) -> LogFacts.pathWithoutQuery( strUrl ), ( ) -> OauthUtils.traceMap( mapParameters ) );

        try
        {
            Instant tokenCreationTime = Instant.now( ); // record the creation time before the request to account for the round trip time
            String strResponse = httpAccess.doPost( strUrl, mapParameters, null, null, mapResponseHeader );
            if ( isRefreshAccepted( strResponse ) )
            {
                newToken = parse( strResponse, tokenCreationTime, clientConfig, authServerConf, null, null );
            }
        }
        catch( IOException e )
        {
            _logger.error( "Error getting a new token with the refresh token: {} ({})", OauthUtils.reason( e ), e.getClass( ).getSimpleName( ) );
        }
        catch( TokenValidationException e )
        {
            _logger.error( "Error getting a new token with the refresh token: {} ({})", OauthUtils.reason( e ), e.getClass( ).getSimpleName( ) );
        }
        catch( HttpAccessException e )
        {
            refreshFailed( e );
        }

        return newToken;
    }

    /**
     * Logs the failure of the use of a refresh token. An expired or revoked token (invalid_grant) is the usual life of a session. A provider that does not
     * answer, or that refuses the client or the request, is a condition to follow: a wrong secret may come as a status 400 or 401. Only the status and the
     * errors defined by the RFC 6749 are written, never the answer of the provider.
     *
     * @param e
     *            the failure
     */
    static void refreshFailed( HttpAccessException e )
    {
        int nStatus = e instanceof InvalidResponseStatus ? ( (InvalidResponseStatus) e ).getResponseStatus( ) : 0;
        String strError = nStatus > 0 ? getError( ( (InvalidResponseStatus) e ).getResponseBody( ) ) : StringUtils.EMPTY;

        if ( ERROR_INVALID_GRANT.equals( strError ) || ( nStatus == HTTP_BAD_REQUEST && !CONFIGURATION_ERRORS.contains( strError ) ) )
        {
            refreshAnswered( );
            _logger.debug( "The provider refused the refresh token: {}", ( ) -> OauthUtils.reason( e ) );
            return;
        }

        boolean bOutage = nStatus == 0 || GATEWAY_STATUS.contains( nStatus );
        String strReason = nStatus > 0 ? "status " + nStatus : RepeatedErrorLog.describe( e );

        if ( CONFIGURATION_ERRORS.contains( strError ) )
        {
            strReason += ", " + strError;
        }

        if ( !bOutage )
        {
            endRefreshFailures( KEY_OUTAGE );
        }

        String strKey = bOutage ? KEY_OUTAGE : KEY_REFRESH + strReason;
        CURRENT_KEYS.add( strKey );
        REPEATED_ERRORS.errorWithoutException( strKey, bOutage ? "OAuth2: the provider can not be reached to use a refresh token (" + strReason + ")"
                : "OAuth2: the provider refused the use of a refresh token (" + strReason + "). Check the identifier and the secret of the client, and the URL.", e );
    }

    /**
     * Tells whether the answer of the provider to a refresh token is a token. The user is logged out otherwise: the reason is written here, with the errors
     * defined by the RFC 6749 only, never the answer itself.
     *
     * @param strResponse
     *            the answer, received with a status that is not an error
     * @return true if the answer holds no error
     */
    static boolean isRefreshAccepted( String strResponse )
    {
        String strReason;

        if ( StringUtils.isEmpty( strResponse ) )
        {
            strReason = "empty answer";
        }
        else
        {
            if ( !strResponse.contains( "\"error\"" ) )
            {
                refreshAnswered( );
                return true;
            }

            String strError = getError( strResponse );

            if ( ERROR_INVALID_GRANT.equals( strError ) )
            {
                // the usual end of a session
                refreshAnswered( );
                _logger.debug( "The provider refused the refresh token: {}", ERROR_INVALID_GRANT );
                return false;
            }

            strReason = CONFIGURATION_ERRORS.contains( strError ) ? strError : "other error";
        }

        endRefreshFailures( KEY_OUTAGE );
        String strKey = KEY_REFRESH + strReason;
        CURRENT_KEYS.add( strKey );
        REPEATED_ERRORS.errorWithoutException( strKey, "OAuth2: the provider gave no token for a refresh token (" + strReason
                + "), the user is logged out. Check the identifier and the secret of the client, and the URL." );
        return false;
    }

    /**
     * Tells that the provider accepts the client: the failures are over
     */
    private static void refreshAnswered( )
    {
        endRefreshFailures( KEY_REFRESH );
    }

    private static void endRefreshFailures( String strPrefix )
    {
        long lCount = 0;

        for ( String strKey : CURRENT_KEYS )
        {
            if ( strKey.startsWith( strPrefix ) && CURRENT_KEYS.remove( strKey ) )
            {
                lCount += REPEATED_ERRORS.end( strKey );
            }
        }

        if ( lCount > 0 )
        {
            _logger.info( "OAuth2: the provider answers again to the use of a refresh token, after {} failed call(s) on this instance", lCount );
        }
    }

    private static String getError( String strBody )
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
     * parse the JSON for a token
     *
     * @param strJson
     *            The JSON
     * @param clientConfig
     *            The client configuration
     * @param serverConfig
     *            The server configuration
     * @param strStoredNonce
     *            The stored nonce
     * @return The Token
     * @throws java.io.IOException
     *             if an error occurs
     * @throws TokenValidationException
     *             If the token validation failed
     */
    public Token parse( String strJson, AuthClientConf clientConfig, AuthServerConf serverConfig, JWTParser jwtParser,
            String strStoredNonce ) throws IOException, TokenValidationException
    {
        return parse( strJson, Instant.now( ), clientConfig, serverConfig, jwtParser, strStoredNonce );
    }

    /**
     * parse the JSON for a token
     *
     * @param strJson
     *            The JSON
     * @param creationTime
     *            The creation time of the token
     * @param clientConfig
     *            The client configuration
     * @param serverConfig
     *            The server configuration
     * @param strStoredNonce
     *            The stored nonce
     * @return The Token
     * @throws java.io.IOException
     *             if an error occurs
     * @throws TokenValidationException
     *             If the token validation failed
     * @since 2.0.0
     */
    public Token parse( String strJson, Instant creationTime, AuthClientConf clientConfig, AuthServerConf serverConfig,
            JWTParser jwtParser, String strStoredNonce ) throws IOException, TokenValidationException
    {
        Token token = MapperService.parse( strJson, new Token( creationTime ) );

        _logger.debug( token );

        if ( jwtParser != null && serverConfig.isEnableJwtParser( ) )
        {
            jwtParser.parseJWT( token, clientConfig, serverConfig, strStoredNonce);
        }
        return token;
    }

}
