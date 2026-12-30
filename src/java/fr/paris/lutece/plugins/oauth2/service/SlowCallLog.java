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

import org.apache.logging.log4j.LogManager;

import fr.paris.lutece.plugins.oauth2.web.Constants;
import fr.paris.lutece.portal.service.util.RepeatedErrorLog;

/**
 * Tells that the provider answers slowly, before it stops to answer: one warning for each kind of call, repeated as {@link RepeatedErrorLog} does
 */
public final class SlowCallLog
{
    public static final String DISCOVERY = "discovery";
    public static final String TOKEN = "token";
    public static final String USERINFO = "userinfo";

    static final RepeatedErrorLog SLOW_CALLS = new RepeatedErrorLog( LogManager.getLogger( Constants.LOGGER_OAUTH2 ) );
    private static final Duration SLOW = Duration.ofSeconds( 2 );

    private SlowCallLog( )
    {
        // static methods only
    }

    /**
     * Writes a warning if the call was slow
     *
     * @param strCall
     *            the kind of call, a constant of this class
     * @param lStart
     *            the value of System.nanoTime( ) before the call
     */
    public static void answered( String strCall, long lStart )
    {
        Duration duration = Duration.ofNanos( System.nanoTime( ) - lStart );

        if ( duration.compareTo( SLOW ) > 0 )
        {
            SLOW_CALLS.warnWithoutException( strCall, "OAuth2: the provider is slow, " + duration.toMillis( ) + " ms to get its answer (" + strCall + ")" );
        }
    }
}
