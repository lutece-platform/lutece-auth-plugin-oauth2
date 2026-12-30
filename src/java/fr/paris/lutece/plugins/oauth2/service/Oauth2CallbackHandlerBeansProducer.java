package fr.paris.lutece.plugins.oauth2.service;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import fr.paris.lutece.plugins.oauth2.business.AuthClientConf;
import fr.paris.lutece.plugins.oauth2.business.AuthServerConf;
import fr.paris.lutece.plugins.oauth2.jwt.JWTParser;
import fr.paris.lutece.plugins.oauth2.web.CallbackHandler;
import fr.paris.lutece.portal.service.util.CdiHelper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Any;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.Produces;
import jakarta.enterprise.inject.literal.NamedLiteral;
import jakarta.inject.Inject;
import jakarta.inject.Named;

import java.util.Optional;


@ApplicationScoped
public class Oauth2CallbackHandlerBeansProducer
{
    private static final Logger LOGGER = LogManager.getLogger( );
    private static final String DEFAULT_JWT_PARSER = "oauth2.jjwtJWTParser";

    @Inject
    private DataClientService _dataClientService;
    @Inject
    private TokenService _tokenService;
    @Inject
    @Named("oauth2.client")
    private AuthClientConf _authClientConf;
    @Inject
    @Any
    private Instance<JWTParser> _jwtParsers;

    /**
     * Produces the OAuth2 CallbackHandler bean
     * 
     * @param oauth2CallbackHandlerServer The OAuth2 server name
     * @param oauth2JwtParser The JWT parser name
     * @param oauth2FormerJwtParser The JWT parser name under the former key. It is used before the documented key, which always has a value in the file of the plugin
     * @param isDefault True if this is the default handler
     * @return The CallbackHandler instance
     */

    @Produces
    @ApplicationScoped
    @Named( "oauth2.callbackHandler" )
    public CallbackHandler produceOauth2CallbackHandler(
        @ConfigProperty( name="oauth2.callbackHandler.server" ) Optional<String> oauth2CallbackHandlerServer,
        @ConfigProperty( name = "oauth2.callbackHandler.jwtParser" ) Optional<String> oauth2JwtParser,
        @ConfigProperty( name = "oauth2.callbackHandler.jWTParser" ) Optional<String> oauth2FormerJwtParser,
        @ConfigProperty( name = "oauth2.callbackHandler.default", defaultValue = "true" ) boolean isDefault )
    {
        return new CallbackHandler(
            "oauth2.callbackHandler",
            CdiHelper.getReference( AuthServerConf.class, oauth2CallbackHandlerServer.orElse( "oauth2.oIDCServer" ) ),
            _authClientConf,
            getJwtParser( getJwtParserName( oauth2JwtParser, oauth2FormerJwtParser ) ),
            isDefault,
            _dataClientService,
            _tokenService
        );
    
    }

    private static String getJwtParserName( Optional<String> jwtParser, Optional<String> formerJwtParser )
    {
        if ( formerJwtParser.isPresent( ) && jwtParser.isPresent( ) && !formerJwtParser.equals( jwtParser ) )
        {
            LOGGER.warn( "OAuth2: the JWT parser is {}, given by the former key oauth2.callbackHandler.jWTParser. The value of oauth2.callbackHandler.jwtParser, {}, is not used: "
                    + "remove the former key to use it.", formerJwtParser.get( ), jwtParser.get( ) );
        }

        return formerJwtParser.or( ( ) -> jwtParser ).orElse( DEFAULT_JWT_PARSER );
    }

    private JWTParser getJwtParser( String strName )
    {
        Instance<JWTParser> parser = _jwtParsers.select( NamedLiteral.of( strName ) );

        if ( parser.isResolvable( ) )
        {
            return parser.get( );
        }

        LOGGER.warn( "OAuth2: no JWT parser is named {}, {} is used. Check oauth2.callbackHandler.jwtParser.", strName, DEFAULT_JWT_PARSER );
        return _jwtParsers.select( NamedLiteral.of( DEFAULT_JWT_PARSER ) ).get( );
    }
}
