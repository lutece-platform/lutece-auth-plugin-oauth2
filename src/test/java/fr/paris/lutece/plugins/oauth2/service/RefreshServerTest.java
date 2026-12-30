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
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.OIDCAuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.web.CallbackHandler;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import fr.paris.lutece.util.httpaccess.HttpAccessService;
import fr.paris.lutece.util.httpaccess.PropertiesHttpClientConfiguration;
import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.portal.service.util.AppException;
import jakarta.enterprise.inject.Vetoed;
import jakarta.inject.Inject;
import jakarta.inject.Named;

/**
 * The server that receives a refresh token is the one of the default callback handler. The providers are local HTTPS servers:
 * an OpenID Connect issuer has to use https.
 */
public class RefreshServerTest extends LuteceTestCase
{
    private static final String STORE_PASSWORD = "test-store";
    private static final String TRUST_STORE = "javax.net.ssl.trustStore";
    private static final String TRUST_STORE_PASSWORD = "javax.net.ssl.trustStorePassword";

    @Inject
    private TokenService _tokenService;
    @Inject
    @Named( "oauth2.server" )
    private AuthServerConf _directServer;
    @Inject
    private CallbackHandlerService _callbackHandlerService;

    private Provider _signInProvider;
    private Provider _otherProvider;
    private Object _previousClient;
    private Object _previousRenewalClient;
    private CallbackHandler _handler;
    private AuthServerConf _previousServer;
    private AuthClientConf _previousClientConf;
    private String _strPreviousTokenUri;
    private String _strPreviousStore;
    private String _strPreviousStorePassword;

    @BeforeEach
    public void startProviders( ) throws Exception
    {
        Path store = createStore( );
        _strPreviousStore = System.getProperty( TRUST_STORE );
        _strPreviousStorePassword = System.getProperty( TRUST_STORE_PASSWORD );
        System.setProperty( TRUST_STORE, store.toString( ) );
        System.setProperty( TRUST_STORE_PASSWORD, STORE_PASSWORD );
        // the client of the JVM may have been built by another test, before the certificate of this one
        _previousClient = clientField( ).get( HttpAccessService.getInstance( ) );
        clientField( ).set( HttpAccessService.getInstance( ), new HttpAccessService( new PropertiesHttpClientConfiguration( ) ).getHttpClient( ) );
        _previousRenewalClient = clientField( ).get( RenewalHttpAccessService.getInstance( ) );
        clientField( ).set( RenewalHttpAccessService.getInstance( ), new HttpAccessService( new PropertiesHttpClientConfiguration( ) ).getHttpClient( ) );
        _signInProvider = new Provider( store );
        _otherProvider = new Provider( store );
        // the container is shared by the test classes: the beans changed by a test are given back their values
        _handler = _callbackHandlerService.getCallbackHandler( null );
        _previousServer = _handler.getAuthServerConf( );
        _previousClientConf = _handler.getAuthClientConf( );
        _strPreviousTokenUri = _directServer.getTokenEndpointUri( );
    }

    @AfterEach
    public void stopProviders( ) throws Exception
    {
        _handler.setAuthServerConf( _previousServer );
        _handler.setAuthClientConf( _previousClientConf );
        _directServer.setTokenEndpointUri( _strPreviousTokenUri );
        _signInProvider._server.stop( 0 );
        _otherProvider._server.stop( 0 );
        clientField( ).set( HttpAccessService.getInstance( ), _previousClient );
        clientField( ).set( RenewalHttpAccessService.getInstance( ), _previousRenewalClient );
        restore( TRUST_STORE, _strPreviousStore );
        restore( TRUST_STORE_PASSWORD, _strPreviousStorePassword );
    }

    /**
     * Without any configuration, the sign-in uses the OpenID Connect server
     */
    @Test
    public void testDefaultServerOfTheSignIn( )
    {
        assertEquals( "oauth2.oIDCServer", _previousServer.getName( ) );
    }

    /**
     * Only the issuer is configured, as the README recommends: no oauth2.server.* key
     */
    @Test
    public void testOnlyTheIssuerIsConfigured( ) throws Exception
    {
        _handler.setAuthServerConf( newOidcServer( _signInProvider ) );
        _directServer.setTokenEndpointUri( "" );

        assertRefreshReachesTheSignInServer( );
    }

    /**
     * Both servers are configured and the sign-in uses the issuer
     */
    @Test
    public void testSignInWithTheIssuerAndBothServersConfigured( ) throws Exception
    {
        _handler.setAuthServerConf( newOidcServer( _signInProvider ) );
        _directServer.setTokenEndpointUri( _otherProvider.url( "/token" ) );

        assertRefreshReachesTheSignInServer( );
    }

    /**
     * Control: sign-in with the addresses of oauth2.server (oauth2.callbackHandler.server=oauth2.server), whatever the issuer
     */
    @Test
    public void testSignInWithTheDirectServer( ) throws Exception
    {
        _handler.setAuthServerConf( _directServer );
        _directServer.setTokenEndpointUri( _signInProvider.url( "/token" ) );

        assertRefreshReachesTheSignInServer( );
    }

    /**
     * The server of the default callback handler is not configured at all, for example on a site with a handler of its own: oauth2.server is used
     */
    @Test
    public void testOnlyTheDirectServerIsConfigured( )
    {
        for ( String strIssuer : new String [ ] { null, "", " " } )
        {
            OIDCAuthServerConf server = new OIDCAuthServerConf( );
            server.setIssuer( strIssuer );
            _handler.setAuthServerConf( server );
            _directServer.setTokenEndpointUri( _otherProvider.url( "/token" ) );
            int nCalls = _otherProvider._nRefresh.get( );

            assertNotNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
            assertTrue( _tokenService.validateRefreshToken( "test-refresh" ) );
            assertEquals( nCalls + 2, _otherProvider._nRefresh.get( ) );
        }
    }

    /**
     * No server is configured: there is no token, and no error for the page
     */
    @Test
    public void testNoServerIsConfigured( )
    {
        _handler.setAuthServerConf( new OIDCAuthServerConf( ) );
        _directServer.setTokenEndpointUri( "" );

        assertNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
        assertFalse( _tokenService.validateRefreshToken( "test-refresh" ) );
    }

    /**
     * A server without a token endpoint, as the configuration of oauth2.server gives it when the key is empty: no call is made
     */
    @Test
    public void testNoTokenEndpoint( ) throws Exception
    {
        // without a client, a call would fail with an error that the service does not expect
        clientField( ).set( RenewalHttpAccessService.getInstance( ), null );
        AuthServerConf server = new AuthServerConf( );
        server.setIssuer( "https://issuer.test" );
        _handler.setAuthServerConf( server );

        for ( String strUrl : new String [ ] { "", " ", null } )
        {
            server.setTokenEndpointUri( strUrl );

            assertNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
            assertFalse( _tokenService.validateRefreshToken( "test-refresh" ) );
        }
    }

    /**
     * The server of the sign-in does not give its configuration, or gives it without a token endpoint: there is no token, and the other server is not called
     */
    @Test
    public void testDiscoveryFails( )
    {
        _directServer.setTokenEndpointUri( _otherProvider.url( "/token" ) );

        for ( String strFailure : new String [ ] { "status", "no token endpoint" } )
        {
            _signInProvider._strDiscoveryFailure = strFailure;
            _handler.setAuthServerConf( newOidcServer( _signInProvider ) );

            assertNull( _tokenService.getTokenByRefreshToken( "test-refresh" ), strFailure );
            assertFalse( _tokenService.validateRefreshToken( "test-refresh" ), strFailure );
        }

        assertTrue( _signInProvider._nDiscovery.get( ) >= 2 );
        assertEquals( 0, _signInProvider._nRefresh.get( ) );
        assertEquals( 0, _otherProvider._nRefresh.get( ) );
    }

    /**
     * The server of the sign-in does not give its configuration, or a configuration that is not valid: one error in the log, not one for each page
     */
    @Test
    public void testDiscoveryFailureIsWrittenOnce( )
    {
        for ( String strFailure : new String [ ] { "status", "other issuer" } )
        {
            _handler.setAuthServerConf( newOidcServer( _signInProvider ) );
            _signInProvider._strDiscoveryFailure = "";
            // the failures of the other tests are over
            assertNotNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
            _signInProvider._strDiscoveryFailure = strFailure;

            try ( LogLines log = new LogLines( Constants.LOGGER_OAUTH2 ); LogLines critical = new LogLines( AppException.class.getName( ) ) )
            {
                for ( int i = 0; i < 3; i++ )
                {
                    assertNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
                }

                assertEquals( 1, log.get( ).stream( ).filter( l -> l.startsWith( "ERROR" ) ).count( ), log.get( ).toString( ) );
                assertTrue( log.get( ).get( 0 ).contains( "OpenID Connect" ), log.get( ).toString( ) );
                assertEquals( 0, critical.get( ).size( ), critical.get( ).toString( ) );
            }
        }
    }

    /**
     * Two servers: the success of one does not end the failure of the other, and the failure of one does not hide the failure of the other
     */
    @Test
    public void testDiscoveryFailuresOfTwoServers( )
    {
        AuthServerConf server = newOidcServer( _signInProvider );
        AuthServerConf otherServer = newOidcServer( _otherProvider );
        // user name, parameters: not for the log
        server.setIssuer( server.getIssuer( ).replace( "https://", "https://test-login@" ) + "?test-parameter" );

        try ( LogLines log = new LogLines( Constants.LOGGER_OAUTH2 ) )
        {
            _otherProvider._strDiscoveryFailure = "status";
            assertFalse( isRenewed( otherServer ) );
            assertTrue( isRenewed( newOidcServer( _signInProvider ) ) );
            assertFalse( isRenewed( otherServer ) );
            assertEquals( 1, log.get( ).size( ), log.get( ).toString( ) );
            assertTrue( log.get( ).get( 0 ).contains( _otherProvider.url( "" ) ), log.get( ).toString( ) );

            _signInProvider._strDiscoveryFailure = "status";
            assertFalse( isRenewed( newOidcServer( _signInProvider ) ) );
            assertEquals( 2, log.get( ).size( ), log.get( ).toString( ) );
            assertTrue( log.get( ).get( 1 ).contains( _signInProvider.url( "" ) ), log.get( ).toString( ) );

            // the HTTP client refuses this address: another cause, another line
            assertFalse( isRenewed( server ) );
            assertEquals( 3, log.get( ).size( ), log.get( ).toString( ) );
            assertFalse( log.get( ).toString( ).contains( "test-login" ) || log.get( ).toString( ).contains( "test-parameter" ), log.get( ).toString( ) );
        }
    }

    private boolean isRenewed( AuthServerConf server )
    {
        _handler.setAuthServerConf( server );
        return _tokenService.getTokenByRefreshToken( "test-refresh" ) != null;
    }

    /**
     * The code of a sign-in goes to the same server as the refresh tokens
     */
    @Test
    public void testCodeOfTheSignIn( ) throws Exception
    {
        _handler.setAuthServerConf( newOidcServer( _signInProvider ) );
        _directServer.setTokenEndpointUri( _otherProvider.url( "/token" ) );

        assertNotNull( _tokenService.getToken( "test-code", new MockHttpServletRequest( ).getSession( true ), null, null ) );
        assertEquals( 1, _signInProvider._nCode.get( ) );
        assertEquals( 0, _otherProvider._nCode.get( ) );

        _handler.setAuthServerConf( new OIDCAuthServerConf( ) );

        assertNotNull( _tokenService.getToken( "test-code", new MockHttpServletRequest( ).getSession( true ), null, null ) );
        assertEquals( 1, _otherProvider._nCode.get( ) );
    }

    /**
     * The client is the one of the default callback handler, and a public client sends no secret, as at the sign-in
     */
    @Test
    public void testClientOfTheHandler( )
    {
        _handler.setAuthServerConf( newOidcServer( _signInProvider ) );
        AuthClientConf client = new AuthClientConf( );
        client.setClientId( "test-client" );
        client.setClientSecret( "test-secret" );
        _handler.setAuthClientConf( client );

        assertNotNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
        assertTrue( _signInProvider._strLastBody.contains( "client_id=test-client" ) );
        assertTrue( _signInProvider._strLastBody.contains( "client_secret=test-secret" ) );

        client.setPublic( true );
        assertNotNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
        assertFalse( _signInProvider._strLastBody.contains( "client_secret" ) );
        assertTrue( _tokenService.validateRefreshToken( "test-refresh" ) );
        assertFalse( _signInProvider._strLastBody.contains( "client_secret" ) );

        client.setClientSecret( null );
        assertNotNull( _tokenService.getTokenByRefreshToken( "test-refresh" ) );
    }

    private static AuthServerConf newOidcServer( Provider provider )
    {
        // built here: its HTTP client trusts the certificate of the test
        OIDCAuthServerConf server = new OIDCAuthServerConf( );
        server.setIssuer( provider.url( "" ) );
        return server;
    }

    /**
     * Gets a token as the default callback handler does at the end of a sign-in, then uses its refresh token
     */
    private void assertRefreshReachesTheSignInServer( ) throws Exception
    {
        // no JWT parser: the ID token is not the subject
        Token token = _tokenService.getToken( null, _handler.getAuthClientConf( ), _handler.getAuthServerConf( ), "test-code",
                new MockHttpServletRequest( ).getSession( true ), null, null, null );
        assertNotNull( token );
        assertEquals( 1, _signInProvider._nCode.get( ), "sign-in" );

        Token renewed = null;
        RuntimeException failure = null;
        try
        {
            renewed = _tokenService.getTokenByRefreshToken( token.getRefreshToken( ) );
        }
        catch( RuntimeException e )
        {
            failure = e;
        }

        assertEquals( 0, _otherProvider._nRefresh.get( ), "calls at the other server" );
        assertEquals( 1, _signInProvider._nRefresh.get( ), "calls with the refresh token at the server of the sign-in, exception: " + failure );
        assertNotNull( renewed );
    }

    private static void restore( String strName, String strValue )
    {
        if ( strValue == null )
        {
            System.clearProperty( strName );
        }
        else
        {
            System.setProperty( strName, strValue );
        }
    }

    private static Field clientField( ) throws NoSuchFieldException
    {
        Field field = HttpAccessService.class.getDeclaredField( "_httpClient" );
        field.setAccessible( true );
        return field;
    }

    private static Path createStore( ) throws IOException, InterruptedException
    {
        Path store = Files.createTempDirectory( Path.of( "target" ), "refresh-server" ).resolve( "test.p12" ).toAbsolutePath( );
        Process process = new ProcessBuilder( Path.of( System.getProperty( "java.home" ), "bin", "keytool" ).toString( ), "-genkeypair", "-alias", "test",
                "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=localhost", "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "2", "-storetype",
                "PKCS12", "-keystore", store.toString( ), "-storepass", STORE_PASSWORD ).redirectErrorStream( true )
                        .redirectOutput( ProcessBuilder.Redirect.DISCARD ).start( );
        assertTrue( process.waitFor( 60, TimeUnit.SECONDS ), "keytool" );
        assertEquals( 0, process.exitValue( ), "keytool" );
        return store;
    }

    /**
     * Identity provider that counts what it receives
     */
    @Vetoed
    private static class Provider
    {
        private final HttpsServer _server;
        final AtomicInteger _nCode = new AtomicInteger( );
        final AtomicInteger _nRefresh = new AtomicInteger( );
        final AtomicInteger _nDiscovery = new AtomicInteger( );
        volatile String _strLastBody;
        volatile String _strDiscoveryFailure = "";

        Provider( Path store ) throws Exception
        {
            KeyStore keyStore = KeyStore.getInstance( store.toFile( ), STORE_PASSWORD.toCharArray( ) );
            KeyManagerFactory factory = KeyManagerFactory.getInstance( KeyManagerFactory.getDefaultAlgorithm( ) );
            factory.init( keyStore, STORE_PASSWORD.toCharArray( ) );
            SSLContext context = SSLContext.getInstance( "TLS" );
            context.init( factory.getKeyManagers( ), null, null );
            _server = HttpsServer.create( new InetSocketAddress( InetAddress.getLoopbackAddress( ), 0 ), 0 );
            _server.setHttpsConfigurator( new HttpsConfigurator( context ) );
            _server.createContext( "/.well-known/openid-configuration", this::discovery );
            _server.createContext( "/token", this::token );
            _server.start( );
        }

        String url( String strPath )
        {
            return "https://localhost:" + _server.getAddress( ).getPort( ) + strPath;
        }

        private void discovery( HttpExchange exchange ) throws IOException
        {
            _nDiscovery.incrementAndGet( );

            if ( "status".equals( _strDiscoveryFailure ) )
            {
                exchange.sendResponseHeaders( 500, -1 );
                exchange.close( );
                return;
            }

            String strTokenEndpoint = !"no token endpoint".equals( _strDiscoveryFailure ) ? "\"token_endpoint\":\"" + url( "/token" ) + "\"," : "";
            String strIssuer = "other issuer".equals( _strDiscoveryFailure ) ? "https://other.test" : url( "" );
            answer( exchange, "{\"issuer\":\"" + strIssuer + "\",\"authorization_endpoint\":\"" + url( "/authorize" ) + "\"," + strTokenEndpoint
                    + "\"jwks_uri\":\"" + url( "/jwks" )
                    + "\",\"response_types_supported\":[\"code\"],\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":[\"RS256\"]}" );
        }

        private void token( HttpExchange exchange ) throws IOException
        {
            String strBody = new String( exchange.getRequestBody( ).readAllBytes( ), StandardCharsets.UTF_8 );
            _strLastBody = strBody;
            int nNumber = strBody.contains( "grant_type=refresh_token" ) ? 1 + _nRefresh.incrementAndGet( ) : _nCode.incrementAndGet( );
            answer( exchange, "{\"access_token\":\"test-access-" + nNumber + "\",\"token_type\":\"Bearer\",\"expires_in\":300,\"refresh_token\":\"test-refresh-"
                    + nNumber + "\"}" );
        }

        private static void answer( HttpExchange exchange, String strBody ) throws IOException
        {
            byte [ ] body = strBody.getBytes( StandardCharsets.UTF_8 );
            exchange.getResponseHeaders( ).add( "Content-Type", "application/json" );
            exchange.sendResponseHeaders( 200, body.length );
            exchange.getResponseBody( ).write( body );
            exchange.close( );
        }
    }
}
