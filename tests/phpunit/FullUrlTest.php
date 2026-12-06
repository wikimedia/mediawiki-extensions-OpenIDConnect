<?php

namespace MediaWiki\Extension\OpenIDConnect\Tests;

use Jumbojett\OpenIDConnectClient;
use MediaWiki\Context\RequestContext;
use MediaWiki\Extension\OpenIDConnect\OpenIDConnect;
use MediaWiki\MainConfigNames;
use MediaWiki\Request\FauxRequest;
use MediaWiki\User\UserIdentityValue;
use MediaWikiIntegrationTestCase;

/**
 * @covers \MediaWiki\Extension\OpenIDConnect\OpenIDConnect::init
 * @covers \MediaWiki\Extension\OpenIDConnect\OpenIDConnect::deauthenticate
 */
class FullUrlTest extends MediaWikiIntegrationTestCase {

	public static function provideServer(): array {
		return [
			'protocol-relative server, HTTPS request' => [ '//wiki.example.org', 'https', 'https://wiki.example.org' ],
			'protocol-relative server, HTTP request' => [ '//wiki.example.org', 'http', 'http://wiki.example.org' ],
			'server with protocol' => [ 'https://wiki.example.org', 'http', 'https://wiki.example.org' ],
		];
	}

	/**
	 * @dataProvider provideServer
	 */
	public function testRedirectAndLogoutUrlsHaveProtocol(
		string $server,
		string $requestProtocol,
		string $expectedServer
	) {
		RequestContext::getMain()->setRequest( new FauxRequest( [], false, null, $requestProtocol ) );
		$this->overrideConfigValues( [
			MainConfigNames::Server => $server,
			MainConfigNames::CanonicalServer => 'https://wiki.example.org',
			MainConfigNames::ArticlePath => '/wiki/$1',
		] );

		// phpcs:ignore Generic.PHP.NoSilencedErrors.Discouraged
		$client = @$this->createNoOpMock( OpenIDConnectClient::class, [
			'setProviderURL',
			'setIssuer',
			'setClientID',
			'setClientSecret',
			'addScope',
			'setRedirectURL',
			'setWellKnownConfigParameters',
			'setCodeChallengeMethod',
			'setTokenEndpointAuthMethodsSupported',
			'setPrivateKeyJwtGenerator',
			'signOut',
		] );
		$client->expects( $this->once() )->method( 'setRedirectURL' )
			->with( $expectedServer . '/wiki/Special:PluggableAuthLogin' );
		$client->expects( $this->once() )->method( 'signOut' )
			->with( $this->anything(), $expectedServer . '/wiki/Main_Page' );

		$services = $this->getServiceContainer();
		$oidc = new OpenIDConnect(
			$services->getMainConfig(),
			$services->getAuthManager(),
			$client,
			$services->getUserIdentityLookup(),
			$services->get( 'UserNameUtils' ),
			$services->get( 'OpenIDConnectStore' ),
			$services->getTitleFactory(),
			$services->getGlobalIdGenerator(),
			$services->getUserFactory()
		);
		$oidc->init( 'configId', [
			'plugin' => 'OpenIDConnect',
			'data' => [
				'providerURL' => 'https://provider.example.org',
				'clientID' => 'clientIDvalue',
				'clientsecret' => 'clientsecretvalue',
				'singleLogout' => true,
			],
		] );

		$services->getAuthManager()->getRequest()->getSession()->setSecret( 'OpenIDConnectIdToken', 'idtoken' );
		$user = new UserIdentityValue( 1, 'Jane' );
		$oidc->deauthenticate( $user );
	}
}
