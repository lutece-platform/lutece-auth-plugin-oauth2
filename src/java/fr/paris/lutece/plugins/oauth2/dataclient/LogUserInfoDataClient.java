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
package fr.paris.lutece.plugins.oauth2.dataclient;

import fr.paris.lutece.plugins.oauth2.web.Constants;
import org.apache.commons.lang3.StringUtils;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import fr.paris.lutece.plugins.oauth2.business.Token;
import fr.paris.lutece.util.http.LogFacts;

/**
 * UserInfoDataClient
 */
public class LogUserInfoDataClient extends AbstractDataClient
{
    private static final String ERROR_TYPE_USERINFO = Constants.ERROR_TYPE_RETRIEVING_USER_INFO;

    /**
     * This client sends the access token of the user to its data server and writes the answer in the response: it is
     * only available on a site that configures the data server (oauth2.dataclient.logUserInfo.dataServerUri).
     *
     * @return true if a data server is configured
     */
    @Override
    public boolean isAvailable( )
    {
        return StringUtils.isNotBlank( getDataServerUri( ) );
    }


    /**
     * {@inheritDoc }
     */
    @Override
    public void handleToken( Token token, HttpServletRequest request, HttpServletResponse response )
    {

        String strData = getData( token );
        _logger.debug( "User info retrieved after the authentication: {}", ( ) -> LogFacts.length( strData ) );

        if ( strData == null )
        {
            // getData has already logged the HTTP error of the userinfo endpoint
            handleError( request, response, ERROR_TYPE_USERINFO );
            return;
        }

        try
        {
            response.getOutputStream( ).write( strData.getBytes( "UTF-8" ) );
        }
        catch( IOException e )
        {
            // the visitor left before the end of the answer
            _logger.debug( "The user info was not sent: {}", e.getClass( ).getSimpleName( ) );
        }
        try
        {
            response.flushBuffer( );
        }
        catch( IOException e )
        {
            _logger.error( "Error during flush response: {}", e.getClass( ).getSimpleName( ) );
        }

    }
}
