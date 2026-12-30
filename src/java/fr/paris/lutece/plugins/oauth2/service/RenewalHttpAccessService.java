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

import java.time.Duration;

import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.portal.service.util.AppPropertiesService;
import fr.paris.lutece.util.httpaccess.HttpAccessService;
import fr.paris.lutece.util.httpaccess.HttpClientConfiguration;
import fr.paris.lutece.util.httpaccess.PropertiesHttpClientConfiguration;

/**
 * HTTP client of the calls made while a signed-in user waits for a page: the use of a refresh token and the new load of the user. These calls
 * never wait without limit for the provider, and are never sent again automatically: a refresh token may be accepted once only.
 * The time to answer is counted for each read, not for the whole call: an answer that comes slowly, piece by piece, may take longer.
 */
public final class RenewalHttpAccessService extends HttpAccessService
{
    /** Time to connect, if httpAccess.connectionTimeout is not set, in milliseconds */
    static final int CONNECTION_TIMEOUT = 3000;
    /** Time to wait for each read of the answer, if httpAccess.socketTimeout is not set, in milliseconds */
    static final int SOCKET_TIMEOUT = 5000;

    /** Time to wait for a free connection of the pool, if httpAccess.connectionRequestTimeout is not set, in milliseconds */
    static final int CONNECTION_REQUEST_TIMEOUT = 1000;
    /**
     * Connections to one host if {@value #PROPERTY_CONNECTIONS_PER_HOST} is not set, or httpAccess.connectionPoolMaxConnectionsPerHost if it is greater:
     * library-httpaccess gives 20 to this property when the site does not set it, too few when all the users wait for the same slow provider
     */
    static final int CONNECTIONS_PER_HOST = 50;
    /** Connections in all if {@value #PROPERTY_CONNECTIONS} is not set, or httpAccess.connectionPoolMaxTotalConnections if it is greater */
    static final int CONNECTIONS = 100;
    static final String PROPERTY_CONNECTIONS_PER_HOST = "oauth2.renewal.connectionPoolMaxConnectionsPerHost";
    static final String PROPERTY_CONNECTIONS = "oauth2.renewal.connectionPoolMaxTotalConnections";

    // before the single instance, which uses it
    private static final Logger _logger = LogManager.getLogger( Constants.LOGGER_OAUTH2 );

    private static final RenewalHttpAccessService _singleton = new RenewalHttpAccessService( );

    private RenewalHttpAccessService( )
    {
        super( getConfiguration( ) );
    }

    /**
     * Gets the single instance
     *
     * @return the instance
     */
    public static HttpAccessService getInstance( )
    {
        return _singleton;
    }

    /**
     * Gets the configuration of the site (httpAccess.*), with a default value for the times and a minimum size for the pool
     *
     * @return the configuration
     */
    public static HttpClientConfiguration getConfiguration( )
    {
        HttpClientConfiguration configuration = new PropertiesHttpClientConfiguration( );

        if ( configuration.getConnectionTimeout( ) == null )
        {
            configuration.setConnectionTimeout( CONNECTION_TIMEOUT );
        }

        if ( configuration.getSocketTimeout( ) == null )
        {
            configuration.setSocketTimeout( SOCKET_TIMEOUT );
        }

        if ( configuration.getConnectionRequestTimeout( ) == null )
        {
            configuration.setConnectionRequestTimeout( CONNECTION_REQUEST_TIMEOUT );
        }

        configuration.setConnectionPoolMaxConnectionPerHost(
                getConnections( PROPERTY_CONNECTIONS_PER_HOST, CONNECTIONS_PER_HOST, configuration.getConnectionPoolMaxConnectionPerHost( ) ) );
        configuration
                .setConnectionPoolMaxTotalConnection( getConnections( PROPERTY_CONNECTIONS, CONNECTIONS, configuration.getConnectionPoolMaxTotalConnection( ) ) );
        // a connection closed by the provider, even just after its last answer, is replaced before the call: a refresh token can not be sent twice
        configuration.setConnectionValidateAfterInactivity( 0L );

        return configuration;
    }

    private static int getConnections( String strProperty, int nMinimum, Integer nHttpAccess )
    {
        int nConnections = 0;

        try
        {
            nConnections = AppPropertiesService.getPropertyInt( strProperty, 0 );
        }
        catch( IllegalArgumentException e )
        {
            _logger.error( "OAuth2: the value of {} is not a number, it is not used", strProperty );
        }

        if ( nConnections > 0 )
        {
            return nConnections;
        }

        return nHttpAccess == null ? nMinimum : Math.max( nMinimum, nHttpAccess );
    }

    /**
     * Gets the longest time of a call whose answer comes in one piece: the wait for a free connection, the connection and the answer
     *
     * @return the time
     */
    public static Duration getLongestCall( )
    {
        HttpClientConfiguration configuration = _singleton.getHttpClientConfiguration( );

        return Duration.ofMillis( (long) configuration.getConnectionRequestTimeout( ) + configuration.getConnectionTimeout( ) + configuration.getSocketTimeout( ) );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    protected HttpClientBuilder getHttpClientBuilder( )
    {
        return super.getHttpClientBuilder( ).disableAutomaticRetries( );
    }
}
