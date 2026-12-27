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
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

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
     * An expired or revoked token writes nothing at the usual level
     */
    @Test
    void testRefusalIsNotAnError( )
    {
        TokenService.refreshFailed( new InvalidResponseStatus( CANARY, 400, CANARY, null ) );
        TokenService.refreshFailed( new InvalidResponseStatus( CANARY, 401, CANARY, null ) );
        assertTrue( _listEvents.isEmpty( ) );
    }

    /**
     * A provider that does not answer, or answers an error of its own, is written once
     */
    @Test
    void testOutageIsWrittenOnce( )
    {
        TokenService.refreshFailed( new HttpAccessException( CANARY, new ConnectException( CANARY ) ) );
        TokenService.refreshFailed( new HttpAccessException( CANARY, new ConnectException( CANARY ) ) );
        TokenService.refreshFailed( new InvalidResponseStatus( CANARY, 503, CANARY, null ) );
        assertEquals( 2, _listEvents.size( ) );
        assertLine( 0, Level.ERROR, "the refresh token can not be used" );
        assertLine( 1, Level.ERROR, "503" );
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
