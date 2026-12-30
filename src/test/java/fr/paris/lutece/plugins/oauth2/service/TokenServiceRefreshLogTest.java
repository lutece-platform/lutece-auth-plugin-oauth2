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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.apache.hc.core5.http.ConnectionRequestTimeoutException;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.util.httpaccess.HttpAccessException;
import fr.paris.lutece.util.httpaccess.InvalidResponseStatus;

/**
 * The refusal of a refresh token is the usual life of a session, a provider that does not answer is an error
 */
public class TokenServiceRefreshLogTest
{
    private static final String CANARY = "canary-url-or-body";

    private final List<LogEvent> _listEvents = new CopyOnWriteArrayList<>( );
    private org.apache.logging.log4j.core.Logger _logger;
    private AbstractAppender _appender;
    private Level _previousLevel;

    @BeforeEach
    void startCapture( )
    {
        TokenService.refreshFailed( new InvalidResponseStatus( CANARY, 400, CANARY, null ) );
        _logger = (org.apache.logging.log4j.core.Logger) LogManager.getLogger( Constants.LOGGER_OAUTH2 );
        _appender = new AbstractAppender( "TokenServiceRefreshLogTest", null, null, true, Property.EMPTY_ARRAY )
        {
            @Override
            public void append( LogEvent event )
            {
                _listEvents.add( event.toImmutable( ) );
            }
        };
        _previousLevel = _logger.getLevel( );
        _appender.start( );
        _logger.addAppender( _appender );
        _logger.setLevel( Level.INFO );
    }

    @AfterEach
    void stopCapture( )
    {
        _logger.removeAppender( _appender );
        _logger.setLevel( _previousLevel );
        _appender.stop( );
        TokenService.refreshFailed( new InvalidResponseStatus( CANARY, 400, CANARY, null ) );
    }

    /**
     * An expired or revoked token writes nothing at the usual level, whatever the status the provider gives it
     */
    @Test
    void testRefusedTokenIsNotAnError( )
    {
        TokenService.refreshFailed( refusal( 400, "{\"error\":\"invalid_grant\",\"error_description\":\"" + CANARY + "\"}" ) );
        TokenService.refreshFailed( refusal( 401, "{\"error\":\"invalid_grant\"}" ) );
        TokenService.refreshFailed( refusal( 400, CANARY ) );
        TokenService.refreshFailed( refusal( 400, "{\"error\":\"" + CANARY + "\"}" ) );
        assertTrue( _listEvents.isEmpty( ) );
    }

    /**
     * A refused client is a wrong configuration, with the status 400 or 401: written once for each, with the error of the RFC and nothing else of the answer
     */
    @Test
    void testRefusedClientIsAnError( )
    {
        for ( int i = 0; i < 3; i++ )
        {
            TokenService.refreshFailed( refusal( 400, "{\"error\":\"invalid_client\",\"error_description\":\"" + CANARY + "\"}" ) );
            TokenService.refreshFailed( refusal( 401, CANARY ) );
        }

        assertEquals( 2, _listEvents.size( ) );
        assertLine( 0, Level.ERROR, "status 400, invalid_client" );
        assertLine( 1, Level.ERROR, "status 401" );
    }

    /**
     * No free connection in the pool of the instance: the provider was not called, the log does not accuse it. Each cause is written once.
     */
    @Test
    void testNoFreeConnectionIsNotAnOutage( )
    {
        for ( int i = 0; i < 3; i++ )
        {
            TokenService.refreshFailed( new HttpAccessException( CANARY, new ConnectionRequestTimeoutException( CANARY ) ) );
            TokenService.refreshFailed( new HttpAccessException( CANARY, new SocketTimeoutException( CANARY ) ) );
        }

        assertEquals( 2, _listEvents.size( ) );
        assertLine( 0, Level.ERROR, "no free connection" );
        assertLine( 1, Level.ERROR, "SocketTimeoutException" );
        assertFalse( _listEvents.get( 0 ).getMessage( ).getFormattedMessage( ).contains( "can not be reached" ) );
        assertEquals( "NO_FREE_CONNECTION", OauthUtils.reason( new HttpAccessException( CANARY, new ConnectionRequestTimeoutException( CANARY ) ) ) );
    }

    /**
     * An error given with a status 200, or an empty answer, logs the user out as well: the reason is written once, without the answer
     */
    @Test
    void testErrorInAnAcceptedAnswer( )
    {
        assertFalse( TokenService.isRefreshAccepted( "{\"error\":\"invalid_grant\"}" ) );
        assertTrue( _listEvents.isEmpty( ) );

        for ( int i = 0; i < 3; i++ )
        {
            assertFalse( TokenService.isRefreshAccepted( "" ) );
            assertFalse( TokenService.isRefreshAccepted( "{\"error\":\"unauthorized_client\",\"error_description\":\"" + CANARY + "\"}" ) );
            assertFalse( TokenService.isRefreshAccepted( "{\"error\":\"" + CANARY + "\"}" ) );
        }

        assertEquals( 3, _listEvents.size( ) );
        assertLine( 0, Level.ERROR, "empty answer" );
        assertLine( 1, Level.ERROR, "unauthorized_client" );
        assertLine( 2, Level.ERROR, "other error" );
        assertTrue( TokenService.isRefreshAccepted( "{\"access_token\":\"x\"}" ) );
    }

    /**
     * A provider that does not answer is written once, a refusal is not hidden by the outage before it
     */
    @Test
    void testOutageThenRefusalThenReturn( )
    {
        TokenService.refreshFailed( new HttpAccessException( CANARY, new ConnectException( CANARY ) ) );
        TokenService.refreshFailed( new HttpAccessException( CANARY, new ConnectException( CANARY ) ) );
        assertEquals( 1, _listEvents.size( ) );
        assertLine( 0, Level.ERROR, "can not be reached" );

        TokenService.refreshFailed( refusal( 401, null ) );
        assertEquals( 3, _listEvents.size( ) );
        assertLine( 1, Level.INFO, "after 2 failed call(s)" );
        assertLine( 2, Level.ERROR, "status 401" );

        TokenService.refreshFailed( refusal( 400, "{\"error\":\"invalid_grant\"}" ) );
        assertEquals( 4, _listEvents.size( ) );
        assertLine( 3, Level.INFO, "after 1 failed call(s)" );
    }

    private static InvalidResponseStatus refusal( int nStatus, String strBody )
    {
        return new InvalidResponseStatus( CANARY, nStatus, strBody, null );
    }

    private void assertLine( int nIndex, Level level, String strFragment )
    {
        LogEvent event = _listEvents.get( nIndex );
        String strMessage = event.getMessage( ).getFormattedMessage( );
        assertEquals( level, event.getLevel( ), strMessage );
        assertTrue( strMessage.contains( strFragment ), strMessage );
        assertFalse( strMessage.contains( CANARY ), strMessage );
        assertNull( event.getThrown( ), "no exception, its message may hold the URL" );
    }
}
