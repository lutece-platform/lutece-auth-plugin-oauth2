/*
 * Copyright (c) 2002-2025, City of Paris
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

import fr.paris.lutece.portal.service.security.SecurityService;
import fr.paris.lutece.portal.service.util.AppPathService;
import fr.paris.lutece.portal.util.mvc.commons.annotations.View;
import fr.paris.lutece.portal.util.mvc.xpage.MVCApplication;
import fr.paris.lutece.portal.util.mvc.xpage.annotations.Controller;
import fr.paris.lutece.portal.web.xpages.XPage;

import java.util.Map;

import org.apache.commons.lang3.StringUtils;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpServletRequest;

/**
 * France Connect XPage Application
 */
@RequestScoped
@Named( "oauth2.xpage.oauth2HandleError" )
@Controller( xpageName = "oauth2HandleError", pagePathI18nKey = "oauth2.xpage.oauth2HandleErrorPath", pageTitleI18nKey = "oauth2.xpage.oauth2HandleErrorTitle" )
public class Oauth2HandleErrorXPage extends MVCApplication
{
    /**
     * 
     */
    private static final long   serialVersionUID      = 1L;

    // Views
    private static final String VIEW_HOME             = "error";

    // Templates
    private static final String TEMPLATE_HANDLE_ERROR = "skin/plugins/oauth2/handle_error.html";

    // Markers
    private static final String MARK_ERROR            = "error";
    private static final String MARK_INVALID_STATE    = "invalid_state";
    private static final String MARK_RETRY_URL        = "retry_url";

    // Parameters
    private static final String PARAMETER_ERROR       = "error";

    /**
     * Build the error page of a failed sign-in. The user is not signed in, so the page does not require it.
     * 
     * @param request
     *            The HTTP request
     * @return The XPage object containing the page content
     */
    @View( value = VIEW_HOME, defaultView = true )
    public XPage getHomePage( HttpServletRequest request )
    {
        Map<String, Object> model = getModel( );

        String strError = request.getParameter( PARAMETER_ERROR );

        if ( Constants.ERROR_TYPE_INVALID_STATE.equals( strError ) )
        {
            // a callback that answers no sign-in of this session: a generic page, with a link to sign in again
            model.put( MARK_INVALID_STATE, true );
            model.put( MARK_RETRY_URL, getRetryUrl( ) );
        }
        else
        {
            model.put( MARK_ERROR, strError );
        }

        return getXPage( TEMPLATE_HANDLE_ERROR, request.getLocale( ), model );
    }

    /**
     * Returns the URL to sign in again: the login page of the site, or the portal when the site has no authentication
     *
     * @return the URL, relative to the site
     */
    static String getRetryUrl( )
    {
        String strUrl = SecurityService.isAuthenticationEnable( ) ? SecurityService.getInstance( ).getLoginPageUrl( ) : null;

        return StringUtils.isNotEmpty( strUrl ) ? strUrl : AppPathService.getPortalUrl( );
    }
}
