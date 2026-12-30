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
import fr.paris.lutece.plugins.oauth2.web.CallbackHandler;
import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.portal.service.util.AppException;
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

    @Inject
    private CallbackHandlerService _callbackHandlerService;

   private static final Logger _logger = LogManager.getLogger(Constants.LOGGER_OAUTH2);
    private static final RepeatedErrorLog REPEATED_ERRORS = new RepeatedErrorLog( _logger );
    private static final String KEY_REFRESH = "oauth2.refreshToken.";
    private static final String KEY_OUTAGE = KEY_REFRESH + "outage";
    private static final String KEY_NO_FREE_CONNECTION = KEY_REFRESH + "noFreeConnection";
    private static final Set<String> CURRENT_KEYS = ConcurrentHashMap.newKeySet( );
    private static final ObjectMapper MAPPER = new ObjectMapper( );

    // Errors of the token endpoint (RFC 6749, section 5.2)
    private static final String ERROR_INVALID_GRANT = "invalid_grant";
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
     * Retrieve a token using an authorization code, at the server of the default callback handler. The server oauth2.server is used if that one is not
     * configured at all.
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

        CallbackHandler handler = getConfiguredHandler( );

        return handler != null
                ? getToken( null, handler.getAuthClientConf( ), handler.getAuthServerConf( ), strAuthorizationCode, session, jWTParser, strStoredNonce, null )
                : getToken( null, _defaultClientConfig, _defaultauthServerConfig, strAuthorizationCode, session, jWTParser, strStoredNonce, null );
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
     * Validate refresh token, at the server of the default callback handler: the one of the sign-in. The server oauth2.server is used if that one is
     * not configured at all.
     * 
     * @param strRefreshToken
     *            refreshToken
     * @return true if the refresh token is already good
     *
     */
    public boolean validateRefreshToken( String strRefreshToken )
    {

        CallbackHandler handler = getConfiguredHandler( );

        return handler != null ? validateRefreshToken( handler.getAuthClientConf( ), handler.getAuthServerConf( ), strRefreshToken )
                : validateRefreshToken( _defaultClientConfig, _defaultauthServerConfig, strRefreshToken );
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
        putClient( mapParameters, clientConfig );
        HttpAccess httpAccess = new HttpAccess( RenewalHttpAccessService.getInstance( ) );

        try
        {
            String strUrl = getTokenEndpointUri( authServerConf );
            _logger.debug( "Validate refresh token: POST {} parameters: {}", ( ) -> LogFacts.pathWithoutQuery( strUrl ), ( ) -> OauthUtils.traceMap( mapParameters ) );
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
     * Get new Token using refresh token, at the server of the default callback handler: the one of the sign-in. The server oauth2.server is used if that one is
     * not configured at all.
     * <p>
     * A class that overrides this method must override {@link #requestToken( String )} instead: the other methods that renew a token do not call this one.
     * </p>
     * 
     * @param strRefreshToken
     *            refreshToken
     * @return the new token, or null if there is none
     *
     */
    public Token getTokenByRefreshToken( String strRefreshToken )
    {
        try
        {
            return requestToken( strRefreshToken );
        }
        catch( NoFreeConnectionException e )
        {
            // already in the log
            return null;
        }
    }

    /**
     * Asks for a new token with a refresh token, at the server of the sign-in. All the methods that renew a token without a given server come here: a service
     * that uses another server overrides this one.
     *
     * @param strRefreshToken
     *            the refresh token
     * @return the new token, or null if there is none
     * @throws NoFreeConnectionException
     *             if all the connections of this instance to the provider are used
     */
    protected Token requestToken( String strRefreshToken ) throws NoFreeConnectionException
    {
        CallbackHandler handler = getConfiguredHandler( );

        return handler != null ? requestToken( handler.getAuthClientConf( ), handler.getAuthServerConf( ), strRefreshToken )
                : requestToken( _defaultClientConfig, _defaultauthServerConfig, strRefreshToken );
    }

    /**
     * Get new Token using the refresh token of a token, at the same server as {@link #getTokenByRefreshToken( String )}. What the provider does not give again
     * is kept from the previous token: the refresh token and the ID token.
     * <p>
     * The text of the ID token may be more recent than the parsed ID token: the parsed one is always the one verified at the sign-in, and a new ID token is
     * about the same subject (OpenID Connect Core, section 12.2). The text is the one sent as id_token_hint at the logout.
     * </p>
     *
     * @param previousToken
     *            the token to renew, with a refresh token
     * @return the new token, or null if there is none
     */
    public Token getTokenByRefreshToken( Token previousToken )
    {
        try
        {
            return renewToken( previousToken );
        }
        catch( NoFreeConnectionException e )
        {
            // already in the log
            return null;
        }
    }

    /**
     * Get new Token as {@link #getTokenByRefreshToken( Token )} does, and tells when the provider was not called: the refresh token is still valid then, and
     * the user may go on with an access token that is not expired.
     *
     * @param previousToken
     *            the token to renew, with a refresh token
     * @return the new token, or null if there is none
     * @throws NoFreeConnectionException
     *             if all the connections of this instance to the provider are used
     */
    public Token renewToken( Token previousToken ) throws NoFreeConnectionException
    {
        Token newToken = requestToken( previousToken.getRefreshToken( ) );

        if ( newToken != null )
        {
            newToken.setIdToken( previousToken.getIdToken( ) );

            if ( StringUtils.isBlank( newToken.getIdTokenString( ) ) )
            {
                newToken.setIdTokenString( previousToken.getIdTokenString( ) );
            }
        }

        return newToken;
    }

    /**
     * Gives the default callback handler, whose client and server are the ones of the sign-in. It is read at each call and not injected: the handler itself
     * needs this service. A server that is configured but does not answer is still the one to use.
     * <p>
     * Limit: on a site with several callback handlers, a user may have signed in with another handler than the default one. The caller has to give the client
     * and the server in that case.
     * </p>
     *
     * @return the default callback handler, or null if its server is not configured at all: the beans oauth2.client and oauth2.server are used then
     */
    private CallbackHandler getConfiguredHandler( )
    {
        CallbackHandler handler = _callbackHandlerService.getCallbackHandler( null );

        return handler != null && handler.getAuthServerConf( ) != null && handler.getAuthServerConf( ).isConfigured( ) ? handler : null;
    }

    /**
     * Puts the identification of the client in the parameters of a call to the token endpoint. A public client has no secret.
     *
     * @param mapParameters
     *            the parameters of the call
     * @param clientConfig
     *            the client configuration
     */
    private static void putClient( Map<String, String> mapParameters, AuthClientConf clientConfig )
    {
        mapParameters.put( Constants.PARAMETER_CLIENT_ID, clientConfig.getClientId( ) );

        if ( !clientConfig.isPublic( ) )
        {
            mapParameters.put( Constants.PARAMETER_CLIENT_SECRET, clientConfig.getClientSecret( ) );
        }
    }

    /**
     * Gives the address of the token endpoint. An OpenID Connect server may have to be asked for it: its failure is the one of any call to the provider.
     *
     * @param authServerConf
     *            the server configuration
     * @return the address
     * @throws HttpAccessException
     *             if the server does not give its configuration, or gives no token endpoint
     */
    private static String getTokenEndpointUri( AuthServerConf authServerConf ) throws HttpAccessException
    {
        String strUrl;

        try
        {
            strUrl = authServerConf.getTokenEndpointUri( );
        }
        catch( RuntimeException e )
        {
            throw new HttpAccessException( "The configuration of the OpenID Connect server can not be read", e );
        }

        if ( StringUtils.isBlank( strUrl ) )
        {
            throw new HttpAccessException( "The server has no token endpoint", null );
        }

        return strUrl;
    }

    /**
     *
     * Get new Token using refresh token
     * <p>
     * A class that overrides this method must override {@link #requestToken( AuthClientConf, AuthServerConf, String )} instead: the other methods that renew a
     * token do not call this one.
     * </p>
     * 
     * @param clientConfig
     *            ClientConf
     * @param authServerConf
     *            AutConf
     * @param strRefreshToken
     *            refreshToken
     * @return the new token, or null if there is none
     *
     */
    public Token getTokenByRefreshToken( AuthClientConf clientConfig, AuthServerConf authServerConf, String strRefreshToken )
    {
        try
        {
            return requestToken( clientConfig, authServerConf, strRefreshToken );
        }
        catch( NoFreeConnectionException e )
        {
            // already in the log
            return null;
        }
    }

    private static boolean isNoFreeConnection( HttpAccessException e )
    {
        return OauthUtils.REASON_NO_FREE_CONNECTION.equals( OauthUtils.reason( e ) );
    }

    /**
     * Asks for a new token with a refresh token
     *
     * @param clientConfig
     *            the client configuration
     * @param authServerConf
     *            the server configuration
     * @param strRefreshToken
     *            the refresh token
     * @return the new token, or null if there is none
     * @throws NoFreeConnectionException
     *             if all the connections of this instance to the provider are used
     */
    protected Token requestToken( AuthClientConf clientConfig, AuthServerConf authServerConf, String strRefreshToken ) throws NoFreeConnectionException
    {

        Map<String, String> mapParameters = new ConcurrentHashMap<String, String>( );
        Map<String, String> mapResponseHeader = new ConcurrentHashMap<String, String>( );
        mapParameters.put( Constants.PARAMETER_GRANT_TYPE, Constants.GRANT_TYPE_REFRESH_TOKEN );
        mapParameters.put( Constants.PARAMETER_REFRESH_TOKEN, strRefreshToken );
        putClient( mapParameters, clientConfig );
        Token newToken = null;
        HttpAccess httpAccess = new HttpAccess( RenewalHttpAccessService.getInstance( ) );

        try
        {
            String strUrl = getTokenEndpointUri( authServerConf );
            _logger.debug( "Get token by refresh token: POST {} parameters: {}", ( ) -> LogFacts.pathWithoutQuery( strUrl ), ( ) -> OauthUtils.traceMap( mapParameters ) );
            Instant tokenCreationTime = Instant.now( ); // record the creation time before the request to account for the round trip time
            long lStart = System.nanoTime( );
            String strResponse = httpAccess.doPost( strUrl, mapParameters, null, null, mapResponseHeader );
            SlowCallLog.answered( SlowCallLog.TOKEN, lStart );
            if ( isRefreshAccepted( strResponse ) )
            {
                newToken = parse( strResponse, tokenCreationTime, clientConfig, authServerConf, null, null );

                if ( StringUtils.isBlank( newToken.getRefreshToken( ) ) )
                {
                    // a new refresh token is optional: the one just used is still valid (RFC 6749, section 6)
                    newToken.setRefreshToken( strRefreshToken );
                }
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

            if ( isNoFreeConnection( e ) )
            {
                throw new NoFreeConnectionException( e );
            }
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
        if ( e.getCause( ) instanceof AppException )
        {
            // the configuration of the OpenID Connect server: its failure is already in the log
            return;
        }

        if ( isNoFreeConnection( e ) )
        {
            CURRENT_KEYS.add( KEY_NO_FREE_CONNECTION );
            REPEATED_ERRORS.errorWithoutException( KEY_NO_FREE_CONNECTION,
                    "OAuth2: a refresh token is not used, there is no free connection in the pool of this instance (" + OauthUtils.REASON_NO_FREE_CONNECTION
                            + "). The provider is slow, or the pool is too small: see " + RenewalHttpAccessService.PROPERTY_CONNECTIONS_PER_HOST + ".",
                    e );
            return;
        }

        int nStatus = e instanceof InvalidResponseStatus ? ( (InvalidResponseStatus) e ).getResponseStatus( ) : 0;
        String strError = nStatus > 0 ? OauthUtils.providerError( ( (InvalidResponseStatus) e ).getResponseBody( ) ) : StringUtils.EMPTY;

        if ( ERROR_INVALID_GRANT.equals( strError ) || ( nStatus == HTTP_BAD_REQUEST && !OauthUtils.isConfigurationError( strError ) ) )
        {
            refreshAnswered( );
            _logger.debug( "The provider refused the refresh token: {}", ( ) -> OauthUtils.reason( e ) );
            return;
        }

        boolean bOutage = nStatus == 0 || GATEWAY_STATUS.contains( nStatus );
        String strReason = nStatus > 0 ? "status " + nStatus : RepeatedErrorLog.describe( e );

        if ( OauthUtils.isConfigurationError( strError ) )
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
     * @return true if the answer holds an access token and no error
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
            boolean bError = strResponse.contains( "\"error\"" );

            if ( !bError && hasAccessToken( strResponse ) )
            {
                refreshAnswered( );
                return true;
            }

            String strError = bError ? OauthUtils.providerError( strResponse ) : StringUtils.EMPTY;

            if ( ERROR_INVALID_GRANT.equals( strError ) )
            {
                // the usual end of a session
                refreshAnswered( );
                _logger.debug( "The provider refused the refresh token: {}", ERROR_INVALID_GRANT );
                return false;
            }

            strReason = OauthUtils.isConfigurationError( strError ) ? strError : ( bError ? "other error" : "no access token" );
        }

        endRefreshFailures( KEY_OUTAGE );
        String strKey = KEY_REFRESH + strReason;
        CURRENT_KEYS.add( strKey );
        REPEATED_ERRORS.errorWithoutException( strKey, "OAuth2: the provider gave no token for a refresh token (" + strReason
                + "). Check the identifier and the secret of the client, and the URL." );
        return false;
    }

    private static boolean hasAccessToken( String strResponse )
    {
        try
        {
            return StringUtils.isNotBlank( MAPPER.readTree( strResponse ).path( "access_token" ).textValue( ) );
        }
        catch( JsonProcessingException e )
        {
            return false;
        }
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
