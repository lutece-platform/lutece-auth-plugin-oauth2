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

import java.util.List;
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

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.plugins.oauth2.jwt.JWTParser;
import fr.paris.lutece.plugins.oauth2.jwt.JjwtJWTParser;
import fr.paris.lutece.plugins.oauth2.web.CallbackHandler;
import fr.paris.lutece.test.LuteceTestCase;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.spi.CreationalContext;
import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.inject.Inject;
import jakarta.inject.Named;

/**
 * The JWT parser of the callback handler of the plugin is the one of the configuration. The handler is produced again by each test: the one of the container
 * was produced once, with the configuration of that moment.
 */
public class CallbackHandlerJwtParserTest extends LuteceTestCase
{
    private static final String KEY = "oauth2.callbackHandler.jwtParser";
    private static final String FORMER_KEY = "oauth2.callbackHandler.jWTParser";
    private static final String OTHER_PARSER = "test.otherJWTParser";

    @Inject
    private BeanManager _beanManager;

    private final List<String> _listWarnings = new CopyOnWriteArrayList<>( );
    private final Logger _logger = (Logger) LogManager.getLogger( Oauth2CallbackHandlerBeansProducer.class );
    private AbstractAppender _appender;

    @BeforeEach
    public void startCapture( )
    {
        // the instance is shared by the tests of the class
        _listWarnings.clear( );
        _appender = new AbstractAppender( "CallbackHandlerJwtParserTest", null, null, true, Property.EMPTY_ARRAY )
        {
            @Override
            public void append( LogEvent event )
            {
                if ( event.getLevel( ) == Level.WARN )
                {
                    _listWarnings.add( event.getMessage( ).getFormattedMessage( ) );
                }
            }
        };
        _appender.start( );
        _logger.addAppender( _appender );
    }

    @AfterEach
    public void clearKeys( )
    {
        _logger.removeAppender( _appender );
        _appender.stop( );
        System.clearProperty( KEY );
        System.clearProperty( FORMER_KEY );
    }

    @Test
    public void testDefaultParser( )
    {
        assertTrue( produceHandler( ).getJWTParser( ) instanceof JjwtJWTParser );
    }

    @Test
    public void testDocumentedKey( )
    {
        System.setProperty( KEY, OTHER_PARSER );

        assertTrue( produceHandler( ).getJWTParser( ) instanceof OtherParser );
        assertTrue( _listWarnings.isEmpty( ) );
    }

    /**
     * A site that uses the former key keeps its parser, although the file of the plugin gives a value to the documented key. The log tells which one is
     * used
     */
    @Test
    public void testFormerKey( )
    {
        System.setProperty( KEY, "oauth2.jjwtJWTParser" );
        System.setProperty( FORMER_KEY, OTHER_PARSER );

        assertTrue( produceHandler( ).getJWTParser( ) instanceof OtherParser );
        assertEquals( 1, _listWarnings.size( ) );
        assertTrue( _listWarnings.get( 0 ).contains( "the JWT parser is " + OTHER_PARSER + ", given by the former key " + FORMER_KEY ), _listWarnings.get( 0 ) );
    }

    @Test
    public void testBothKeysWithTheSameValue( )
    {
        System.setProperty( KEY, OTHER_PARSER );
        System.setProperty( FORMER_KEY, OTHER_PARSER );

        assertTrue( produceHandler( ).getJWTParser( ) instanceof OtherParser );
        assertTrue( _listWarnings.isEmpty( ) );
    }

    /**
     * oauth2.mitreJWTParser was documented and does not exist any more: the sign-in still works
     */
    @Test
    public void testUnknownParser( )
    {
        System.setProperty( KEY, "oauth2.mitreJWTParser" );

        assertTrue( produceHandler( ).getJWTParser( ) instanceof JjwtJWTParser );
        assertEquals( 1, _listWarnings.size( ) );
    }

    private CallbackHandler produceHandler( )
    {
        @SuppressWarnings( "unchecked" )
        Bean<CallbackHandler> bean = (Bean<CallbackHandler>) _beanManager.resolve( _beanManager.getBeans( "oauth2.callbackHandler" ) );
        CreationalContext<CallbackHandler> context = _beanManager.createCreationalContext( bean );
        return bean.create( context );
    }

    /**
     * Parser of a site
     */
    @ApplicationScoped
    @Named( OTHER_PARSER )
    public static class OtherParser implements JWTParser
    {
        @Override
        public void parseJWT( Token token, AuthClientConf clientConfig, AuthServerConf serverConfig, String strStoredNonce )
        {
            // not used
        }

        @Override
        public String parseJWT( String strJwt, AuthClientConf clientConfig, AuthServerConf serverConfig )
        {
            return strJwt;
        }
    }
}
