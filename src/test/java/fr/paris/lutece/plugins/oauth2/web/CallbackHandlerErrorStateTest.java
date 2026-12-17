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
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.dataclient.DataClient;
import fr.paris.lutece.plugins.oauth2.dataclient.LogUserInfoDataClient;
import fr.paris.lutece.plugins.oauth2.jwt.JWTParser;
import fr.paris.lutece.plugins.oauth2.service.DataClientService;
import fr.paris.lutece.plugins.oauth2.service.TokenService;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import fr.paris.lutece.test.mocks.MockHttpServletResponse;
import jakarta.enterprise.inject.Vetoed;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

/**
 * CallbackHandler Test: an answer of the authorization server (error or code) is handled only if its state is the one of a pending
 * authorization request of the session
 */
public class CallbackHandlerErrorStateTest extends LuteceTestCase
{
    private static final String HANDLER_NAME = "test";
    private static final String ERROR_LOGIN_REQUIRED = "login_required";
    private static final String FORGED_STATE = "forged";

    @Vetoed
    private static class RedirectResponse extends MockHttpServletResponse
    {
        private String _strRedirectUrl;

        @Override
        public void sendRedirect( String strUrl ) throws IOException
        {
            _strRedirectUrl = strUrl;
        }
    }

    /**
     * Data client that records the error it is asked to handle and the token it receives
     */
    @Vetoed
    private static class RecordingDataClient extends LogUserInfoDataClient
    {
        private String _strHandledError;
        private Token _token;

        @Override
        public void handleError( HttpServletRequest request, HttpServletResponse response, String strError )
        {
            _strHandledError = strError;
        }

        @Override
        public void handleToken( Token token, HttpServletRequest request, HttpServletResponse response )
        {
            _token = token;
        }
    }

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

    /**
     * Token service that records the code exchanges instead of calling the token endpoint
     */
    @Vetoed
    private static class RecordingTokenService extends TokenService
    {
        private int _nCalls;
        private String _strNonce;

        @Override
        public Token getToken( String strRedirectUri, AuthClientConf clientConfig, AuthServerConf authServerConf, String strAuthorizationCode,
                HttpSession session, JWTParser jWTParser, String strStoredNonce, String strCodeVerifier )
        {
            _nCalls++;
            _strNonce = strStoredNonce;
            return new Token( );
        }
    }

    private RecordingDataClient _dataClient;
    private RecordingTokenService _tokenService;
    private CallbackHandler _handler;

    /**
     * A new handler, data client and token service for each test (the test instance is shared by the tests)
     */
    @BeforeEach
    public void newHandler( )
    {
        _dataClient = new RecordingDataClient( );
        _tokenService = new RecordingTokenService( );
        AuthClientConf clientConf = new AuthClientConf( );
        clientConf.setRedirectUri( "http://localhost/servlet/plugins/oauth2/callback" );
        _handler = new CallbackHandler( HANDLER_NAME, new AuthServerConf( ), clientConf, null, true, new OneDataClientService( _dataClient ),
                _tokenService );
    }

    /**
     * Request of a callback in a given session (not a CDI bean)
     */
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

    private static MockHttpServletRequest answer( String strName, String strValue, String strState, HttpSession session )
    {
        MockHttpServletRequest request = ( session != null ) ? new SessionRequest( session ) : new MockHttpServletRequest( );
        request.addParameter( strName, strValue );
        request.addParameter( "bck_prompt_url", "https://attacker.example" );
        if ( strState != null )
        {
            request.addParameter( Constants.PARAMETER_STATE, strState );
        }
        return request;
    }

    private static MockHttpServletRequest error( String strState, HttpSession session )
    {
        return answer( Constants.PARAMETER_ERROR, ERROR_LOGIN_REQUIRED, strState, session );
    }

    private static HttpSession newSession( )
    {
        return new MockHttpServletRequest( ).getSession( true );
    }

    private RedirectResponse handle( MockHttpServletRequest request )
    {
        RedirectResponse response = new RedirectResponse( );
        _handler.handle( request, response );
        return response;
    }

    private void assertRefused( RedirectResponse response )
    {
        assertNull( _dataClient._strHandledError, "the data client must not run its error flow without the state of the session" );
        assertNull( _dataClient._token );
        assertEquals( 0, _tokenService._nCalls, "a code with a wrong state must never reach the token endpoint" );
        assertNotNull( response._strRedirectUrl );
        assertTrue( response._strRedirectUrl.contains( Constants.ERROR_TYPE_INVALID_STATE ), response._strRedirectUrl );
        assertFalse( response._strRedirectUrl.contains( "attacker" ), response._strRedirectUrl );
        assertFalse( response._strRedirectUrl.contains( ERROR_LOGIN_REQUIRED ), response._strRedirectUrl );
    }

    @SuppressWarnings( "unchecked" )
    private Map<String, PendingAuthorization> pendings( HttpSession session )
    {
        Object object = session.getAttribute( _handler.getPendingAuthorizationsAttributeName( ) );
        return ( object == null ) ? Map.of( ) : (Map<String, PendingAuthorization>) object;
    }

    @Test
    public void testErrorWithSessionStateCallsDataClient( )
    {
        HttpSession session = newSession( );
        PendingAuthorization pending = _handler.createPendingAuthorization( session );

        handle( error( pending.getState( ), session ) );

        assertEquals( ERROR_LOGIN_REQUIRED, _dataClient._strHandledError );
        assertFalse( pendings( session ).containsKey( pending.getState( ) ), "the state is used once" );

        _dataClient._strHandledError = null;
        assertRefused( handle( error( pending.getState( ), session ) ) );
    }

    @Test
    public void testErrorWithoutStateDoesNotCallDataClient( )
    {
        HttpSession session = newSession( );
        PendingAuthorization pending = _handler.createPendingAuthorization( session );

        assertRefused( handle( error( null, session ) ) );
        assertTrue( pendings( session ).containsKey( pending.getState( ) ), "a refused callback does not change the session" );
    }

    @Test
    public void testErrorWithOtherStateDoesNotCallDataClient( )
    {
        HttpSession session = newSession( );
        PendingAuthorization pending = _handler.createPendingAuthorization( session );

        assertRefused( handle( error( FORGED_STATE, session ) ) );
        assertTrue( pendings( session ).containsKey( pending.getState( ) ), "a refused callback does not change the session" );
    }

    @Test
    public void testErrorWithoutSessionDoesNotCallDataClient( )
    {
        MockHttpServletRequest request = error( FORGED_STATE, null );

        assertRefused( handle( request ) );
        assertNull( request.getSession( false ), "no session is created for a refused callback" );
    }

    @Test
    public void testCodeWithOtherStateDoesNotCallDataClient( )
    {
        HttpSession session = newSession( );
        _handler.createPendingAuthorization( session );

        assertRefused( handle( answer( Constants.PARAMETER_CODE, "code", FORGED_STATE, session ) ) );
    }

    @Test
    public void testCodeWithoutStateNeverReachesTokenEndpoint( )
    {
        HttpSession session = newSession( );
        _handler.createPendingAuthorization( session );

        assertRefused( handle( answer( Constants.PARAMETER_CODE, "code", null, session ) ) );
    }

    @Test
    public void testCodeWithSessionStateIsExchangedWithItsNonce( )
    {
        HttpSession session = newSession( );
        PendingAuthorization pending = _handler.createPendingAuthorization( session );

        handle( answer( Constants.PARAMETER_CODE, "code", pending.getState( ), session ) );

        assertEquals( 1, _tokenService._nCalls );
        assertEquals( pending.getNonce( ), _tokenService._strNonce );
        assertNotNull( _dataClient._token );
        assertFalse( pendings( session ).containsKey( pending.getState( ) ), "the state is used once" );
    }

    /**
     * Two sign-ins started in two tabs of the same session: both answers are accepted, each with the nonce of its own request
     */
    @Test
    public void testTwoPendingStatesBothSucceed( )
    {
        HttpSession session = newSession( );
        PendingAuthorization first = _handler.createPendingAuthorization( session );
        PendingAuthorization second = _handler.createPendingAuthorization( session );

        handle( answer( Constants.PARAMETER_CODE, "code1", first.getState( ), session ) );
        assertEquals( 1, _tokenService._nCalls );
        assertEquals( first.getNonce( ), _tokenService._strNonce );

        handle( answer( Constants.PARAMETER_CODE, "code2", second.getState( ), session ) );
        assertEquals( 2, _tokenService._nCalls );
        assertEquals( second.getNonce( ), _tokenService._strNonce );
        assertTrue( pendings( session ).isEmpty( ) );
    }

    @Test
    public void testExpiredStateIsRefused( )
    {
        HttpSession session = newSession( );
        PendingAuthorization pending = _handler.createPendingAuthorization( session );
        PendingAuthorization expired = new PendingAuthorization( pending.getState( ), pending.getNonce( ), null,
                System.currentTimeMillis( ) - CallbackHandler.PENDING_AUTHORIZATION_MAX_AGE - 1000L );
        Map<String, PendingAuthorization> mapPending = new LinkedHashMap<>( );
        mapPending.put( expired.getState( ), expired );
        session.setAttribute( _handler.getPendingAuthorizationsAttributeName( ), mapPending );

        assertRefused( handle( error( pending.getState( ), session ) ) );
    }

    @Test
    public void testOldestPendingStateIsDroppedBeyondTheLimit( )
    {
        HttpSession session = newSession( );
        PendingAuthorization oldest = _handler.createPendingAuthorization( session );
        for ( int i = 0; i < CallbackHandler.MAX_PENDING_AUTHORIZATIONS; i++ )
        {
            _handler.createPendingAuthorization( session );
        }

        assertEquals( CallbackHandler.MAX_PENDING_AUTHORIZATIONS, pendings( session ).size( ) );
        assertRefused( handle( error( oldest.getState( ), session ) ) );
    }
}
