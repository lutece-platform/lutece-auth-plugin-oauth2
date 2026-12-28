/*
 * Copyright (c) 2002-2026, City of Paris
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
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.IDToken;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.dataclient.DataClient;
import fr.paris.lutece.plugins.oauth2.dataclient.LogUserInfoDataClient;
import fr.paris.lutece.plugins.oauth2.jwt.JjwtJWTParser;
import fr.paris.lutece.plugins.oauth2.service.DataClientService;
import fr.paris.lutece.plugins.oauth2.service.TokenService;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import fr.paris.lutece.test.mocks.MockHttpServletResponse;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.enterprise.inject.Vetoed;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

/**
 * What the plugin writes in the logs, at the finest level : reason codes, never a token, a secret, an answer of the provider nor user data
 */
public class LogContentTest extends LuteceTestCase
{
    private static final String CLIENT_SECRET = "canary-client-secret-canary-client-secret-canary-client-secret-canary";
    private static final String CODE = "canary-code";
    private static final String VERIFIER = "canary-verifier";
    private static final String ACCESS_TOKEN = "canary-access-token";
    private static final String REFRESH_TOKEN = "canary-refresh-token";
    private static final String SUBJECT = "canary-subject";
    private static final String USER_INFO = "canary-user-info";
    private static final String BODY = "canary-body";
    private static final List<String> CANARIES = List.of( CLIENT_SECRET, CODE, VERIFIER, ACCESS_TOKEN, REFRESH_TOKEN, SUBJECT, USER_INFO, BODY );

    private final List<String> _listMessages = new CopyOnWriteArrayList<>( );
    private final List<String> _listSecrets = new CopyOnWriteArrayList<>( );
    private final Map<Logger, Level> _mapLevels = new HashMap<>( );
    private AbstractAppender _appender;
    private HttpServer _server;
    private int _nStatus;
    private String _strBody;
    private String _strRedirectUrl;
    private AuthClientConf _clientConf;
    private AuthServerConf _serverConf;
    private CallbackHandler _handler;

    /** Response that keeps the redirect URL (not a CDI bean) */
    @Vetoed
    private class RedirectResponse extends MockHttpServletResponse
    {
        @Override
        public void sendRedirect( String strUrl ) throws IOException
        {
            _strRedirectUrl = strUrl;
        }
    }

    /** Request in a given session (not a CDI bean) */
    @Vetoed
    private static class SessionRequest extends MockHttpServletRequest
    {
        private final HttpSession _session;

        SessionRequest( HttpSession session )
        {
            _session = session;
        }

        @Override
        public HttpSession getSession( )
        {
            return _session;
        }

        @Override
        public HttpSession getSession( boolean bCreate )
        {
            return _session;
        }
    }

    /** The service of one data client (not a CDI bean) */
    @Vetoed
    private static class OneDataClientService extends DataClientService
    {
        private final DataClient _dataClient;

        OneDataClientService( DataClient dataClient )
        {
            _dataClient = dataClient;
        }

        @Override
        public boolean isDataClient( String strName )
        {
            return true;
        }

        @Override
        public DataClient getClient( HttpServletRequest request )
        {
            return _dataClient;
        }
    }

    /** Appender that keeps the messages, and the text of the exceptions (not a CDI bean) */
    @Vetoed
    private class ListAppender extends AbstractAppender
    {
        ListAppender( )
        {
            super( "LogContentTest", null, null, true, Property.EMPTY_ARRAY );
        }

        @Override
        public void append( LogEvent event )
        {
            _listMessages.add( event.getMessage( ).getFormattedMessage( ) );
            for ( Throwable t = event.getThrown( ); t != null; t = t.getCause( ) )
            {
                _listMessages.add( String.valueOf( t ) );
            }
        }
    }

    @BeforeEach
    public void start( ) throws IOException
    {
        _listMessages.clear( );
        _listSecrets.clear( );
        _strRedirectUrl = null;
        _nStatus = 200;
        _strBody = null;
        _server = HttpServer.create( new InetSocketAddress( InetAddress.getLoopbackAddress( ), 0 ), 0 );
        _server.createContext( "/token", exchange -> answer( exchange, _nStatus, _strBody ) );
        _server.createContext( "/userinfo", exchange -> answer( exchange, 200, "{\"name\":\"" + USER_INFO + "\"}" ) );
        _server.start( );
        String strUrl = "http://" + InetAddress.getLoopbackAddress( ).getHostAddress( ) + ":" + _server.getAddress( ).getPort( );

        _clientConf = new AuthClientConf( );
        _clientConf.setClientId( "client" );
        _clientConf.setClientSecret( CLIENT_SECRET );
        _clientConf.setRedirectUri( "http://localhost/servlet/plugins/oauth2/callback" );
        _serverConf = new AuthServerConf( );
        _serverConf.setAuthorizationEndpointUri( strUrl + "/authorize" );
        _serverConf.setTokenEndpointUri( strUrl + "/token" );
        _serverConf.setEnableJwtParser( true );
        _serverConf.setIDTokenSignatureAlgorithmNames( Set.of( "HS512" ) );
        LogUserInfoDataClient dataClient = new LogUserInfoDataClient( );
        dataClient.setDataServerUri( strUrl + "/userinfo" );
        dataClient.setScope( Set.of( "openid" ) );
        _handler = new CallbackHandler( "test", _serverConf, _clientConf, new JjwtJWTParser( ), true, new OneDataClientService( dataClient ),
                new TokenService( ) );

        _appender = new ListAppender( );
        _appender.start( );
        for ( String strLogger : List.of( Constants.LOGGER_OAUTH2, "lutece.httpaccess", "fr.paris.lutece", "lutece.application", "lutece.error", "lutece.debug" ) )
        {
            Logger logger = (Logger) LogManager.getLogger( strLogger );
            _mapLevels.put( logger, logger.getLevel( ) );
            logger.addAppender( _appender );
            logger.setLevel( Level.ALL );
        }
    }

    @AfterEach
    public void stop( )
    {
        _mapLevels.forEach( ( logger, level ) -> {
            logger.removeAppender( _appender );
            logger.setLevel( level );
        } );
        _mapLevels.clear( );
        _appender.stop( );
        _server.stop( 0 );
    }

    private static void answer( com.sun.net.httpserver.HttpExchange exchange, int nStatus, String strBody ) throws IOException
    {
        exchange.getRequestBody( ).readAllBytes( );
        byte [ ] body = strBody.getBytes( StandardCharsets.UTF_8 );
        exchange.getResponseHeaders( ).add( "Content-Type", "application/json" );
        exchange.sendResponseHeaders( nStatus, body.length );
        exchange.getResponseBody( ).write( body );
        exchange.close( );
    }

    /**
     * Signs in : the callback receives a code, exchanges it and reads the user info
     */
    private void signIn( String strNonce, long lValidity, String strKey )
    {
        HttpSession session = new MockHttpServletRequest( ).getSession( true );
        PendingAuthorization pending = _handler.createPendingAuthorization( session );
        if ( _strBody == null )
        {
            Date now = new Date( );
            String strJwt = Jwts.builder( ).claim( Constants.CLAIM_NONCE, strNonce == null ? pending.getNonce( ) : strNonce ).subject( SUBJECT )
                    .issuer( "issuer" ).audience( ).add( "client" ).and( ).issuedAt( now ).expiration( new Date( now.getTime( ) + lValidity ) )
                    .signWith( Keys.hmacShaKeyFor( strKey.getBytes( StandardCharsets.UTF_8 ) ), Jwts.SIG.HS512 ).compact( );
            _listSecrets.add( strJwt );
            _strBody = "{\"access_token\":\"" + ACCESS_TOKEN + "\",\"token_type\":\"Bearer\",\"expires_in\":60,\"refresh_token\":\"" + REFRESH_TOKEN
                    + "\",\"id_token\":\"" + strJwt + "\"}";
        }
        _listSecrets.add( pending.getState( ) );
        _listSecrets.add( pending.getNonce( ) );
        MockHttpServletRequest request = new SessionRequest( session );
        request.addParameter( Constants.PARAMETER_CODE, CODE );
        request.addParameter( Constants.PARAMETER_STATE, pending.getState( ) );
        _handler.handle( request, new RedirectResponse( ) );
        _strBody = null;
    }

    private void assertLogged( String strText )
    {
        assertTrue( _listMessages.stream( ).anyMatch( m -> m.contains( strText ) ), strText + " in " + _listMessages );
    }

    private void assertNoSecret( )
    {
        List<String> listSecrets = new CopyOnWriteArrayList<>( CANARIES );
        listSecrets.addAll( _listSecrets );
        List<String> listTexts = new CopyOnWriteArrayList<>( _listMessages );
        listTexts.add( String.valueOf( _strRedirectUrl ) );
        for ( String strSecret : listSecrets )
        {
            for ( String strForm : List.of( strSecret, URLEncoder.encode( strSecret, StandardCharsets.UTF_8 ),
                    Base64.getEncoder( ).encodeToString( strSecret.getBytes( StandardCharsets.UTF_8 ) ) ) )
            {
                assertFalse( listTexts.stream( ).anyMatch( m -> m.contains( strForm ) ), strForm + " in " + listTexts );
            }
        }
    }

    private void assertFailure( String strReason )
    {
        assertLogged( strReason );
        assertTrue( String.valueOf( _strRedirectUrl ).contains( "ERROR_RETRIEVING_TOKEN_" + strReason ), _strRedirectUrl );
        assertNoSecret( );
    }

    @Test
    public void testSignIn( )
    {
        signIn( null, 60000L, CLIENT_SECRET );
        assertNull( _strRedirectUrl );
        assertLogged( "parameters: [" );
        assertLogged( "access_token: present (19 characters)" );
        assertLogged( "IDToken [aud: [client], iss: issuer" );
        assertLogged( "User info retrieved after the authentication: present" );
        assertNoSecret( );
    }

    @Test
    public void testAuthorizationRequest( )
    {
        HttpSession session = new MockHttpServletRequest( ).getSession( true );
        _handler.handle( new SessionRequest( session ), new RedirectResponse( ) );
        assertLogged( "/authorize, state " );
        for ( String strName : List.of( "state", "nonce" ) )
        {
            String strValue = _strRedirectUrl.replaceFirst( ".*[?&]" + strName + "=([^&]*).*", "$1" );
            assertFalse( _listMessages.stream( ).anyMatch( m -> m.contains( strValue ) ), strName );
        }
    }

    @Test
    public void testProviderError( )
    {
        _nStatus = 500;
        _strBody = "{\"error\":\"" + BODY + "\"}";
        signIn( null, 60000L, CLIENT_SECRET );
        assertFailure( "PROVIDER_STATUS_500" );
    }

    @Test
    public void testInvalidJson( )
    {
        _strBody = "{\"access_token\":\"" + ACCESS_TOKEN + "\", " + BODY;
        signIn( null, 60000L, CLIENT_SECRET );
        assertFailure( "PROVIDER_INVALID_JSON" );
    }

    @Test
    public void testExpiredToken( )
    {
        signIn( null, -3600000L, CLIENT_SECRET );
        assertFailure( "TOKEN_EXPIRED" );
    }

    @Test
    public void testWrongSignature( )
    {
        signIn( null, 60000L, CLIENT_SECRET + "-other" );
        assertFailure( "TOKEN_WRONG_SIGNATURE" );
    }

    @Test
    public void testWrongNonce( )
    {
        signIn( "other", 60000L, CLIENT_SECRET );
        assertFailure( "NONCE_MISMATCH" );
    }

    @Test
    public void testRefreshToken( )
    {
        _nStatus = 400;
        _strBody = "{\"error\":\"" + BODY + "\"}";
        TokenService service = new TokenService( );
        assertFalse( service.validateRefreshToken( _clientConf, _serverConf, REFRESH_TOKEN ) );
        assertNull( service.getTokenByRefreshToken( _clientConf, _serverConf, REFRESH_TOKEN ) );
        assertLogged( "The provider refused the refresh token: PROVIDER_STATUS_400" );
        assertNoSecret( );
    }

    @Test
    public void testToString( )
    {
        Token token = new Token( );
        token.setAccessToken( ACCESS_TOKEN );
        token.setRefreshToken( REFRESH_TOKEN );
        token.setIdTokenString( BODY );
        IDToken idToken = new IDToken( );
        idToken.setSubject( SUBJECT );
        idToken.setNonce( VERIFIER );
        _listMessages.add( token.toString( ) );
        _listMessages.add( idToken.toString( ) );
        assertLogged( "sub: present" );
        assertNoSecret( );
    }
}
