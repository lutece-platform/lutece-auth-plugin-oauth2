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

import fr.paris.lutece.portal.service.util.RepeatedErrorLog;
import java.io.IOException;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import fr.paris.lutece.plugins.oauth2.service.CallbackHandlerService;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import fr.paris.lutece.util.http.SecurityUtil;

/**
 * OAuth Callback Servlet - Handles OAuth2 authorization callback
 */
@WebServlet( name = "oauth2AuthCallback", urlPatterns = { "/servlet/plugins/oauth2/callback" } )
@ApplicationScoped
public class OAuthCallbackServlet extends HttpServlet
{
    private static final Logger LOGGER = LogManager.getLogger( );
    private static final RepeatedErrorLog HANDLER_ERRORS = new RepeatedErrorLog( LOGGER );
    private static final long serialVersionUID = 2L;
    @Inject
    private CallbackHandlerService _callbackHandlerService;

    /**
     * {@inheritDoc }
     */
    @Override
    protected void service( HttpServletRequest request, HttpServletResponse response ) throws ServletException, IOException
    {
        String strHandlerNameParam = request.getParameter( Constants.PARAMETER_HANDLER_NAME );

        CallbackHandler handler = _callbackHandlerService.getCallbackHandler( strHandlerNameParam );

        if ( handler == null )
        {
            // the name comes from the request: any visitor can cause the line, it is counted
            HANDLER_ERRORS.warnWithoutException( "handler", "OAuth2 callback: a request names no known handler and there is no default handler, it is refused. Check the configuration"
                    + " if users cannot sign in or sign out" );
            LOGGER.debug( "OAuth2 callback: unknown handler {}", ( ) -> SecurityUtil.logForgingProtect( strHandlerNameParam ) );
            response.setStatus( HttpServletResponse.SC_INTERNAL_SERVER_ERROR );
            return;
        }

        handler.handle( request, response );
    }

}
