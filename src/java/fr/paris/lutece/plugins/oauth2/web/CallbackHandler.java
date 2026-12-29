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
package fr.paris.lutece.plugins.oauth2.web;

import java.io.IOException;
import java.io.Serializable;
import java.io.UnsupportedEncodingException;
import java.math.BigInteger;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.apache.commons.lang3.StringUtils;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.dataclient.DataClient;
import fr.paris.lutece.plugins.oauth2.jwt.JWTParser;
import fr.paris.lutece.plugins.oauth2.jwt.TokenValidationException;
import fr.paris.lutece.plugins.oauth2.service.DataClientService;
import fr.paris.lutece.plugins.oauth2.service.PkceUtil;
import fr.paris.lutece.plugins.oauth2.service.TokenService;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.portal.service.util.AppPropertiesService;
import fr.paris.lutece.portal.web.l10n.LocaleService;
import fr.paris.lutece.util.http.LogFacts;
import fr.paris.lutece.util.http.SecurityUtil;
import fr.paris.lutece.util.httpaccess.HttpAccessException;
import fr.paris.lutece.util.url.UrlItem;
import fr.paris.lutece.plugins.oauth2.service.OauthUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * CallbackHandler
 */
public class CallbackHandler implements Serializable
{
    private static final Logger LOGGER = LogManager.getLogger( );
    private static final String PROPERTY_ERROR_PAGE = "oauth2.error.page";
    /** Number of authorization requests of a session that may wait for their answer (sign-ins started in several tabs) */
    static final int MAX_PENDING_AUTHORIZATIONS = 5;
    /** Time an authorization request may wait for its answer, in milliseconds */
    static final long PENDING_AUTHORIZATION_MAX_AGE = 10L * 60L * 1000L;
    private static final String PENDING_AUTHORIZATIONS_SESSION_VARIABLE = "pending_authorizations";
    private static final long serialVersionUID = 1L;
    private static final Logger _logger = LogManager.getLogger(Constants.LOGGER_OAUTH2);
    private String _handlerName;
    private AuthServerConf _authServerConf;
    private AuthClientConf _authClientConf;
    private JWTParser _jWTParser;
    private boolean _bDefault;
   
    private DataClientService _dataClientService;
    
    private TokenService _tokenService;


    public CallbackHandler( )
    {
    }
    /**constructor
     * @param strHandlerName handler name
     * @param authServerConf   authServerConf
     * @param authClientConf authClientConf
     * @param jWTParser jwtParser
     * @param bDefault true if the handler is the default handler
     */
    public CallbackHandler( String strHandlerName, AuthServerConf authServerConf, AuthClientConf authClientConf, JWTParser jWTParser,boolean bDefault, DataClientService dataClientService, TokenService tokenService )
    {
        _authServerConf = authServerConf;
        _authClientConf = authClientConf;
        _jWTParser = jWTParser;
        _bDefault = bDefault;
        _dataClientService = dataClientService;
        _tokenService = tokenService;
        _handlerName=strHandlerName;
    }


    
    /**
     * @return the authServerConf
     */
    public AuthServerConf getAuthServerConf( )
    {
        return _authServerConf;
    }

    /**
     * @param authServerConf
     *            the authServerConf to set
     */
    public void setAuthServerConf( AuthServerConf authServerConf )
    {
        _authServerConf = authServerConf;
    }

    /**
     * @return the authClientConf
     */
    public AuthClientConf getAuthClientConf( )
    {
        return _authClientConf;
    }

    /**
     * @param authClientConf
     *            the authClientConf to set
     */
    public void setAuthClientConf( AuthClientConf authClientConf )
    {
        _authClientConf = authClientConf;
    }

    /**
     * Handle the callback
     * 
     * @param request
     *            The HTTP request
     * @param response
     *            The HTTP response
     */
    void handle( HttpServletRequest request, HttpServletResponse response )
    {
        if ( !checkDataClient( request, response ) )
        {
            return;
        }

        String strError = request.getParameter( Constants.PARAMETER_ERROR );
        String strCode = request.getParameter( Constants.PARAMETER_CODE );

        if ( strError == null && strCode == null )
        {
            handleAuthorizationRequest( request, response );

            return;
        }

        // An answer (error or code) is handled only if it answers an authorization request of this session: checked before
        // anything is written in the session, before the data client is called and before any code exchange
        PendingAuthorization pending = consumePendingAuthorization( request );

        if ( pending == null )
        {
            _logger.info( "OAuth2 callback refused: its state matches no pending authorization request of the session" );
            redirectToErrorPage( request, response, Constants.ERROR_TYPE_INVALID_STATE );
        }
        else
            if ( strError != null )
            {
                handleError( request, response, strError );
            }
            else
            {
                handleAuthorizationCodeResponse( request, response, pending );
            }
    }

    /*** Logout the user */
    void logout( HttpServletRequest request, HttpServletResponse response )
    {
        if ( !checkDataClient( request, response ) )
        {
            return;
        }

        DataClient dataClient = _dataClientService.getClient( request );
        UrlItem url = new UrlItem( _authServerConf.getLogoutEndpointUri());
        url.addParameter( Constants.PARAMETER_CLIENT_ID, _authClientConf.getClientId( ) );
        try {
            url.addParameter( Constants.PARAMETER_POST_LOGOUT_REDIRECT_URI, URLEncoder.encode( generatePostLogoutRedirectUri(request, dataClient), "UTF-8" ));
        } catch (UnsupportedEncodingException e) {
                _logger.error( "error during urlEncode of param {}", Constants.PARAMETER_POST_LOGOUT_REDIRECT_URI, e );
        }
        String strIdTokenInt = request.getParameter( Constants.PARAMETER_ID_TOKEN_HINT );
        if(strIdTokenInt!=null)
        {
        	url.addParameter( Constants.PARAMETER_ID_TOKEN_HINT, strIdTokenInt );
        }
        try
        {
            response.sendRedirect( url.getUrl( ) );
        }
        catch( IOException ex )
        {
            _logger.debug( "OAuth2: the redirect to the logout page was not sent to the visitor", ex );
        }
    }

    /**
     * Handle an error
     *
     * @param request
     *            The HTTP request
     * @param response
     *            The HTTP response
     * @param strError
     *            The Error message
     */
    private void handleError( HttpServletRequest request, HttpServletResponse response, String strError )
    {
        DataClient dataClient = _dataClientService.getClient( request );

        if ( dataClient != null )
        {
            // handle error of the data client
            dataClient.handleError( request, response, strError );
        }
        else
        {
            // default method if there is no dataclient
            _logger.info( "OAuth2 error : {}", ( ) -> SecurityUtil.logForgingProtect( StringUtils.defaultString( strError ) ) );
            redirectToErrorPage( request, response, strError );
        }
    }

    /**
     * Checks that the data client asked in the request exists. An unknown data client is logged and the user is redirected to the error page,
     * instead of an error 500.
     *
     * @param request
     *            The HTTP request
     * @param response
     *            The HTTP response
     * @return true if the request asks no data client or an existing one, false if the response has been sent
     */
    private boolean checkDataClient( HttpServletRequest request, HttpServletResponse response )
    {
        String strDataClientName = request.getParameter( Constants.PARAMETER_DATA_CLIENT );

        if ( StringUtils.isEmpty( strDataClientName ) || _dataClientService.isDataClient( strDataClientName ) )
        {
            return true;
        }

        _logger.warn( "OAuth2 callback : no data client found with the name {}", SecurityUtil.logForgingProtect( strDataClientName ) );
        redirectToErrorPage( request, response, Constants.ERROR_TYPE_UNKNOWN_DATA_CLIENT );

        return false;
    }

    /**
     * Redirects to the error page of the plugin
     *
     * @param request
     *            The HTTP request
     * @param response
     *            The HTTP response
     * @param strError
     *            The Error message
     */
    private void redirectToErrorPage( HttpServletRequest request, HttpServletResponse response, String strError )
    {
        try
        {
            UrlItem url = new UrlItem( AppPathService.getBaseUrl( request ) + AppPropertiesService.getProperty( PROPERTY_ERROR_PAGE ) );
            url.addParameter( Constants.PARAMETER_ERROR, URLEncoder.encode( StringUtils.defaultString( strError ), StandardCharsets.UTF_8 ) );
            response.sendRedirect( url.getUrl( ) );
        }
        catch( IOException ex )
        {
            _logger.debug( "OAuth2: the redirect to the error page was not sent to the visitor", ex );
        }
    }

    /**
     * Handle an authorization request to obtain an authorization code
     * 
     * @param request
     *            The HTTP request
     * @param response
     *            The HTTP response
     */
    private void handleAuthorizationRequest( HttpServletRequest request, HttpServletResponse response )
    {
        try
        {
            HttpSession session = request.getSession( true );

            DataClient dataClient = _dataClientService.getClient( request );

            UrlItem url = new UrlItem( _authServerConf.getAuthorizationEndpointUri( ) );
            url.addParameter( Constants.PARAMETER_CLIENT_ID, _authClientConf.getClientId( ) );
            url.addParameter( Constants.PARAMETER_RESPONSE_TYPE, Constants.RESPONSE_TYPE_CODE );
            url.addParameter( Constants.PARAMETER_REDIRECT_URI, URLEncoder.encode( generateRedirectUrl( request, dataClient ), "UTF-8" ) );
            url.addParameter( Constants.PARAMETER_SCOPE, dataClient.getScopes( ) );
            PendingAuthorization pending = createPendingAuthorization( session );
            url.addParameter( Constants.PARAMETER_STATE, pending.getState( ) );
            url.addParameter( Constants.PARAMETER_NONCE, pending.getNonce( ) );
            if ( pending.getCodeVerifier( ) != null )
            {
                url.addParameter( Constants.PARAMETER_CODE_CHALLENGE, createCodeChallenge( pending.getCodeVerifier( ) ) );
                url.addParameter( Constants.PARAMETER_CODE_CHALLENGE_METHOD, "S256" );
            }
            
            
            

            addUiLocales( url, request );
            addComplementaryParameters( url, request );
            addBackPromptUrl(url, request);
            
            String strAcrValues = dataClient.getAcrValues( );
            if ( strAcrValues != null )
            {
                url.addParameter( Constants.PARAMETER_ACR_VALUES, strAcrValues );
            }

            String strUrl = url.getUrl( );
            _logger.debug( "OAuth2 authorization request: {}, state {}, nonce {}, PKCE {}", ( ) -> LogFacts.pathWithoutQuery( strUrl ),
                    ( ) -> LogFacts.fingerprint( pending.getState( ) ), ( ) -> LogFacts.fingerprint( pending.getNonce( ) ), ( ) -> pending.getCodeVerifier( ) != null );
            response.sendRedirect( strUrl );
        }
        catch( IOException ex )
        {
            _logger.error( "Error retrieving an authorization code: {} ({})", OauthUtils.reason( ex ), ex.getClass( ).getSimpleName( ) );
            handleError( request, response, Constants.ERROR_TYPE_RETRIEVING_AUTHORIZATION_CODE );
        }
    }

    /**
     * Handle an request that contains an authorization code
     *
     * @param request
     *            The HTTP request
     * @param response
     *            The HTTP response
     * @param pending
     *            The authorization request this code answers (its state is checked)
     */
    private void handleAuthorizationCodeResponse( HttpServletRequest request, HttpServletResponse response, PendingAuthorization pending )
    {
        String strCode = request.getParameter( Constants.PARAMETER_CODE );

        _logger.info( "OAuth Authorization code received" );

        try
        {
            HttpSession session = request.getSession( );
            DataClient dataClient = _dataClientService.getClient( request );
            String strRedirectUri = generateRedirectUrl( request, dataClient );
            Token token = getToken( strRedirectUri, strCode, session, pending );
            dataClient.handleToken( token, request, response );
        }
        catch( IOException | HttpAccessException | TokenValidationException ex )
        {
            // the message of the exception may hold the answer of the provider : neither in the log, nor in the URL of the error page
            String strReason = OauthUtils.reason( ex );
            _logger.error( "Error retrieving the token: {} ({})", strReason, ex.getClass( ).getSimpleName( ) );
            handleError( request, response, Constants.ERROR_TYPE_RETRIEVING_TOKEN + strReason );
        }
    }

    /**
     * Retieve a token using an authorization code
     * 
     * @param the
     *            client redirect Uri
     * @param strAuthorizationCode
     *            The authorization code
     * @param session
     *            The HTTP session
     * @param pending
     *            The authorization request the code answers: its nonce and PKCE code verifier
     * @return The token
     * @throws IOException
     *             if an error occurs
     * @throws HttpAccessException
     *             if an error occurs
     * @throws TokenValidationException
     *             If the token validation failed
     */
    private Token getToken( String strRedirectUri, String strAuthorizationCode, HttpSession session, PendingAuthorization pending )
            throws IOException, HttpAccessException, TokenValidationException
    {

        return _tokenService.getToken( strRedirectUri, _authClientConf, _authServerConf, strAuthorizationCode, session, _jWTParser,
                pending.getNonce( ), pending.getCodeVerifier( ) );

    }

    ////////////////////////////////////////////////////////////////////////////
    // Pending authorization requests: state, nonce and PKCE code verifier

    /**
     * Creates an authorization request (cryptographically random state and nonce, PKCE code verifier when the client uses PKCE) and
     * keeps it in the session with the other pending ones: the oldest are dropped beyond {@link #MAX_PENDING_AUTHORIZATIONS}, the
     * expired ones are dropped.
     *
     * @param session
     *            The session
     * @return The authorization request
     */
    PendingAuthorization createPendingAuthorization( HttpSession session )
    {
        String strCodeVerifier = null;

        if ( ( _authClientConf != null ) && _authClientConf.isPkce( ) )
        {
            try
            {
                strCodeVerifier = PkceUtil.generateCodeVerifier( );
            }
            catch( UnsupportedEncodingException e )
            {
                LOGGER.error( "OAuth2: the PKCE code verifier cannot be generated", e );
            }
        }

        long lNow = System.currentTimeMillis( );
        PendingAuthorization pending = new PendingAuthorization( newRandomValue( ), newRandomValue( ), strCodeVerifier, lNow );

        synchronized( this )
        {
            Map<String, PendingAuthorization> mapPending = getPendingAuthorizations( session, lNow );
            mapPending.put( pending.getState( ), pending );

            Iterator<String> iterator = mapPending.keySet( ).iterator( );
            while ( mapPending.size( ) > MAX_PENDING_AUTHORIZATIONS )
            {
                iterator.next( );
                iterator.remove( );
            }
            session.setAttribute( getPendingAuthorizationsAttributeName( ), mapPending );
        }

        return pending;
    }

    /**
     * Finds the pending authorization request the callback answers, by its state, and removes it (a state is used once). Nothing is
     * written in the session, and no session is created, when the state matches no pending request.
     *
     * @param request
     *            The HTTP request of the callback
     * @return The authorization request, null if the state is missing, unknown or expired
     */
    private PendingAuthorization consumePendingAuthorization( HttpServletRequest request )
    {
        String strState = request.getParameter( Constants.PARAMETER_STATE );
        HttpSession session = request.getSession( false );

        if ( ( strState == null ) || ( session == null ) )
        {
            return null;
        }

        synchronized( this )
        {
            Map<String, PendingAuthorization> mapPending = getPendingAuthorizations( session, System.currentTimeMillis( ) );
            PendingAuthorization pending = mapPending.remove( strState );

            if ( pending != null )
            {
                session.setAttribute( getPendingAuthorizationsAttributeName( ), mapPending );
            }

            return pending;
        }
    }

    /**
     * Returns a copy of the pending authorization requests of the session, without the expired ones
     *
     * @param session
     *            The session
     * @param lNow
     *            The current time, in milliseconds
     * @return The pending authorization requests by state, the oldest first
     */
    private Map<String, PendingAuthorization> getPendingAuthorizations( HttpSession session, long lNow )
    {
        Map<String, PendingAuthorization> mapPending = new LinkedHashMap<>( );
        Object object = session.getAttribute( getPendingAuthorizationsAttributeName( ) );

        if ( object instanceof Map )
        {
            for ( Object value : ( (Map<?, ?>) object ).values( ) )
            {
                if ( value instanceof PendingAuthorization && !( (PendingAuthorization) value ).isExpired( lNow, PENDING_AUTHORIZATION_MAX_AGE ) )
                {
                    PendingAuthorization pending = (PendingAuthorization) value;
                    mapPending.put( pending.getState( ), pending );
                }
            }
        }

        return mapPending;
    }

    /**
     * @return the name of the session attribute that keeps the pending authorization requests of this handler
     */
    String getPendingAuthorizationsAttributeName( )
    {
        return getHandlerName( ) == null ? PENDING_AUTHORIZATIONS_SESSION_VARIABLE : getHandlerName( ) + PENDING_AUTHORIZATIONS_SESSION_VARIABLE;
    }

    /**
     * @return a cryptographically random value, for a state or a nonce
     */
    private static String newRandomValue( )
    {
        return new BigInteger( 128, new SecureRandom( ) ).toString( 16 );
    }

    /**
     * Computes the PKCE code challenge (S256) of a code verifier
     *
     * @param strCodeVerifier
     *            The code verifier
     * @return The code challenge, null if it cannot be computed
     */
    private static String createCodeChallenge( String strCodeVerifier )
    {
        try
        {
            return PkceUtil.generateCodeChallenge( strCodeVerifier );
        }
        catch( UnsupportedEncodingException | NoSuchAlgorithmException e )
        {
            LOGGER.error( "OAuth2: the PKCE code challenge cannot be generated", e );
        }

        return null;
    }

    /**
     * get the handler Name
     * 
     * @return the handler name
     */
    public String getHandlerName( )
    {
        return _handlerName;
    }

    /**
     * set the handler name
     * 
     * @param _handlerName
     *            specify the handler Name
     */
    public void setHandlerName( String _handlerName )
    {
        this._handlerName = _handlerName;
    }

    /**
     * 
     * @return JWTParser
     */
    public JWTParser getJWTParser( )
    {
        return _jWTParser;
    }

    /**
     * 
     * @param jWTParser
     *            set JwtParser
     */
    public void setJWTParser( JWTParser jWTParser )
    {
        this._jWTParser = jWTParser;
    }

    /**
     * 
     * @return true if the handler is the default handler
     */
    public boolean isDefault( )
    {
        return _bDefault;
    }

    /**
     * 
     * @param _bDefault
     *            true if the handler is the default handler
     */
    public void setDefault( boolean _bDefault )
    {
        this._bDefault = _bDefault;
    }

    /**
     * Adds the language of the user in the application, so that the authorization server shows its pages in the same language. A
     * complementary parameter of the request with the same name takes precedence, as a parameter must not be sent twice.
     *
     * @param url
     *            the URL of the authorization request
     * @param request
     *            the HTTP request
     */
    private void addUiLocales( UrlItem url, HttpServletRequest request )
    {
        String [ ] strComplementaryParams = request.getParameterValues( Constants.PARAMETER_COMPLEMENTARY_PARAMETER );

        if ( strComplementaryParams != null )
        {
            for ( String strComplementaryParam : strComplementaryParams )
            {
                if ( strComplementaryParam.startsWith( Constants.PARAMETER_UI_LOCALES + "=" ) )
                {
                    return;
                }
            }
        }

        url.addParameter( Constants.PARAMETER_UI_LOCALES, LocaleService.getContextUserLocale( request ).toLanguageTag( ) );
    }

    private void addComplementaryParameters( UrlItem url, HttpServletRequest request )
    {
        String[] strComplementaryParams = request.getParameterValues( Constants.PARAMETER_COMPLEMENTARY_PARAMETER );
        String strParamValue;
        String strParamCode;
       
        if ( strComplementaryParams!=null && strComplementaryParams.length > 0  )
        {
        	for (int i = 0; i < strComplementaryParams.length; i++) {
        	
        		if(strComplementaryParams[i].contains( "=" )) 
        		{
	        		 strParamCode = strComplementaryParams[i].split( "=" ) [0];
	                 strParamValue = strComplementaryParams[i].substring( strComplementaryParams[i].indexOf( "=" ) + 1, strComplementaryParams[i].length( ) );
	                 try
	                 {
	                     strParamValue = URLEncoder.encode( strParamValue, "UTF-8" );
	                 }
	                 catch( UnsupportedEncodingException e )
	                 {
	                     _logger.error( "error during urlEncode of param {}", strParamCode, e );
	                 }
	                 url.addParameter( strParamCode, strParamValue );
        		}
        		
        	}
        	
        }

    }
    
    
    
    private void addBackPromptUrl( UrlItem url, HttpServletRequest request )
    {
        String strBackPromptUrl= request.getParameter( Constants.PARAMETER_BACK_PROMPT_URL);
  
        if ( !StringUtils.isEmpty( strBackPromptUrl) )
        {
            try
            {
            	
            	  url.addParameter( Constants.PARAMETER_BACK_PROMPT_URL, URLEncoder.encode( strBackPromptUrl, "UTF-8" ) );
        
            }
            catch( UnsupportedEncodingException e )
            {
                _logger.error( "error during urlEncode of param {}", Constants.PARAMETER_BACK_PROMPT_URL, e );
            }
          
        }

    }
    

    /**
     * Generate Redirect Url
     * 
     * @param request
     *            the httpServletRequest
     * @param dataClient
     *            the dataCleint
     * @return the
     * 
     */
    private String generateRedirectUrl( HttpServletRequest request, DataClient dataClient )
    {
        String stRedirectUrl = _authClientConf.getRedirectUri( );
        UrlItem url = new UrlItem(stRedirectUrl);

        if ( StringUtils.isEmpty( stRedirectUrl ) )
        {
            stRedirectUrl = _dataClientService.getDataClientUrl( request, dataClient.getName( ), getHandlerName( ) );
            url=new UrlItem(stRedirectUrl);
        
        }
        else
        {
        	
            // add dataclient and handler name parameter
           url.addParameter(Constants.PARAMETER_DATA_CLIENT, dataClient.getName( ));
           if ( getHandlerName( ) != null )
            {
        	   url.addParameter(Constants.PARAMETER_HANDLER_NAME,  getHandlerName( ));
                
            }
        }
        
        String strBackPromptUrl= request.getParameter( Constants.PARAMETER_BACK_PROMPT_URL);
        
        if ( !StringUtils.isEmpty( strBackPromptUrl) )
        {
        	
			try {
				
				  url.addParameter(Constants.PARAMETER_BACK_PROMPT_URL,URLEncoder.encode(strBackPromptUrl, "UTF-8"));
			
			} catch (UnsupportedEncodingException e) {
				_logger.error(
						"error during urlEncode of param {}", Constants.PARAMETER_BACK_PROMPT_URL, e);
			}
        	
        }
        
        return url.getUrl();
    }


        /**
     * Generate Post Logout Redirect Uri
     * 
     * @param request
     *            the httpServletRequest
     * @param dataClient
     *            the dataCleint
     * @return the
     * 
     */
    private String generatePostLogoutRedirectUri( HttpServletRequest request, DataClient dataClient )
    {
        String strPostLogoutRedirectUri = _authClientConf.getPostLogoutRedirectUri( );
        UrlItem url = new UrlItem(strPostLogoutRedirectUri!=null && StringUtils.isNotEmpty(strPostLogoutRedirectUri)?strPostLogoutRedirectUri:AppPathService.getBaseUrl( request ) );
        return url.getUrl();
    }

}
