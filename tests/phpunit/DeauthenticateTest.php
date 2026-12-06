<?php

namespace MediaWiki\Extension\OpenIDConnect\Tests;

use Jumbojett\OpenIDConnectClient;
use MediaWiki\Extension\OpenIDConnect\OpenIDConnect;
use MediaWiki\User\UserIdentityValue;
use MediaWikiIntegrationTestCase;
use Psr\Log\LoggerInterface;

/**
 * @covers \MediaWiki\Extension\OpenIDConnect\OpenIDConnect::deauthenticate
 */
class DeauthenticateTest extends MediaWikiIntegrationTestCase {

	public function testLogoutWithoutIdToken() {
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
		$client->expects( $this->never() )->method( 'signOut' );
		$logger = $this->createMock( LoggerInterface::class );
		$logger->expects( $this->once() )->method( 'warning' );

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
		$oidc->setLogger( $logger );
		$oidc->init( 'configId', [
			'plugin' => 'OpenIDConnect',
			'data' => [
				'providerURL' => 'https://provider.example.org',
				'clientID' => 'clientIDvalue',
				'clientsecret' => 'clientsecretvalue',
				'singleLogout' => true,
			],
		] );

		$user = new UserIdentityValue( 1, 'Jane' );
		$oidc->deauthenticate( $user );
	}
}
