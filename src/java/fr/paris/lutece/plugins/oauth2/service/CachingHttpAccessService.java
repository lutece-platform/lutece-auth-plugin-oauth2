package fr.paris.lutece.plugins.oauth2.service;

import org.apache.hc.client5.http.impl.cache.CachingHttpClientBuilder;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;

import fr.paris.lutece.util.httpaccess.HttpAccessService;
import fr.paris.lutece.util.httpaccess.HttpClientConfiguration;

/**
 * HTTP client of the OpenID Connect configuration and of the signature keys, kept as long as the provider allows it. A failed call is not sent again
 * automatically: the HTTP client would wait as long as the provider asks for (Retry-After), whatever the times of the calls.
 */
public class CachingHttpAccessService extends HttpAccessService
{

    public CachingHttpAccessService( HttpClientConfiguration httpClientConfiguration )
    {
        super( checkConnections( httpClientConfiguration ) );
    }

    private static HttpClientConfiguration checkConnections( HttpClientConfiguration httpClientConfiguration )
    {
        // a connection closed by the provider is replaced before the call, which is not sent again
        httpClientConfiguration.setConnectionValidateAfterInactivity( 0L );
        return httpClientConfiguration;
    }

    @Override
    protected HttpClientBuilder getHttpClientBuilder( )
    {
        return CachingHttpClientBuilder.create( ).disableAutomaticRetries( );
    }

}
