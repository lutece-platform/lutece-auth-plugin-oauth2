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

import java.io.Serializable;

/**
 * An authorization request sent by this session and not answered yet: the state given to the authorization server, with the nonce
 * and the PKCE code verifier of the same request. Kept in the session (a few of them, so that sign-ins started in several tabs
 * all succeed), used once.
 */
final class PendingAuthorization implements Serializable
{
    private static final long serialVersionUID = 1L;

    private final String _strState;
    private final String _strNonce;
    private final String _strCodeVerifier;
    private final long _lCreationTime;

    /**
     * Constructor
     *
     * @param strState
     *            the state
     * @param strNonce
     *            the nonce
     * @param strCodeVerifier
     *            the PKCE code verifier, null without PKCE
     * @param lCreationTime
     *            the creation time, in milliseconds
     */
    PendingAuthorization( String strState, String strNonce, String strCodeVerifier, long lCreationTime )
    {
        _strState = strState;
        _strNonce = strNonce;
        _strCodeVerifier = strCodeVerifier;
        _lCreationTime = lCreationTime;
    }

    /**
     * @return the state
     */
    String getState( )
    {
        return _strState;
    }

    /**
     * @return the nonce
     */
    String getNonce( )
    {
        return _strNonce;
    }

    /**
     * @return the PKCE code verifier, null without PKCE
     */
    String getCodeVerifier( )
    {
        return _strCodeVerifier;
    }

    /**
     * @return the creation time, in milliseconds
     */
    long getCreationTime( )
    {
        return _lCreationTime;
    }

    /**
     * Tells whether the request is too old to be answered
     *
     * @param lNow
     *            the current time, in milliseconds
     * @param lMaxAge
     *            the maximum age, in milliseconds
     * @return true if expired
     */
    boolean isExpired( long lNow, long lMaxAge )
    {
        return lNow - _lCreationTime > lMaxAge;
    }
}
