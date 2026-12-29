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
import java.util.Locale;
import java.util.Set;

import org.junit.jupiter.api.Test;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.dataclient.AbstractDataClientTest;
import fr.paris.lutece.plugins.oauth2.dataclient.DataClient;
import fr.paris.lutece.plugins.oauth2.dataclient.LogUserInfoDataClient;
import fr.paris.lutece.plugins.oauth2.service.DataClientService;
import fr.paris.lutece.portal.web.l10n.LocaleService;
import fr.paris.lutece.test.LuteceTestCase;
import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import fr.paris.lutece.test.mocks.MockHttpServletResponse;
import jakarta.enterprise.inject.Vetoed;
import jakarta.servlet.http.HttpServletRequest;

/**
 * CallbackHandler Test: the language of the user is sent to the authorization server
 */
public class CallbackHandlerUiLocalesTest extends LuteceTestCase
{
    /**
     * Response that keeps the redirect URL (not a CDI bean)
     */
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
     * Data client service that always gives the same data client (not a CDI bean)
     */
    @Vetoed
    private static class OneDataClientService extends DataClientService
    {
        @Override
        public DataClient getClient( HttpServletRequest request )
        {
            LogUserInfoDataClient dataClient = new LogUserInfoDataClient( );
            dataClient.setScope( Set.of( "openid" ) );

            return dataClient;
        }
    }

    /**
     * Starts a sign-in
     *
     * @param request
     *            the request
     * @return the URL of the authorization request
     */
    private static String authorizationUrl( HttpServletRequest request )
    {
        AuthServerConf serverConf = new AuthServerConf( );
        serverConf.setAuthorizationEndpointUri( "https://provider.example/authorize" );
        AuthClientConf clientConf = new AuthClientConf( );
        clientConf.setClientId( "client" );
        clientConf.setRedirectUri( "http://localhost/servlet/plugins/oauth2/callback" );
        RedirectResponse response = new RedirectResponse( );

        new CallbackHandler( "test", serverConf, clientConf, null, true, new OneDataClientService( ), null ).handle( request, response );

        assertNotNull( response._strRedirectUrl );

        return response._strRedirectUrl;
    }

    @Test
    public void testSelectedLanguageIsSent( )
    {
        for ( Locale locale : new Locale [ ] { Locale.ENGLISH, Locale.FRENCH } )
        {
            MockHttpServletRequest request = new MockHttpServletRequest( );
            LocaleService.setUserSelectedLocale( request, locale );

            String strUrl = authorizationUrl( request );

            assertEquals( locale.getLanguage( ), AbstractDataClientTest.getParameter( strUrl, Constants.PARAMETER_UI_LOCALES ), strUrl );
        }
    }

    /**
     * The language asked by the sign-in address wins, and the parameter is sent only once: a repeated parameter is refused by the
     * authorization server
     */
    @Test
    public void testComplementaryParameterTakesPrecedence( )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( );
        LocaleService.setUserSelectedLocale( request, Locale.ENGLISH );
        request.addParameter( Constants.PARAMETER_COMPLEMENTARY_PARAMETER, Constants.PARAMETER_UI_LOCALES + "=fr" );

        String strUrl = authorizationUrl( request );

        assertEquals( "fr", AbstractDataClientTest.getParameter( strUrl, Constants.PARAMETER_UI_LOCALES ), strUrl );
        assertEquals( strUrl.indexOf( Constants.PARAMETER_UI_LOCALES + "=" ), strUrl.lastIndexOf( Constants.PARAMETER_UI_LOCALES + "=" ), strUrl );
    }
}
