<?php

namespace MediaWiki\Extension\OpenIDConnect\Tests;

use Exception;
use Jumbojett\OpenIDConnectClient;
use Jumbojett\OpenIDConnectClientException;
use MediaWiki\Context\RequestContext;
use MediaWiki\Extension\OpenIDConnect\OpenIDConnect;
use MediaWikiIntegrationTestCase;
use Psr\Log\LoggerInterface;

/**
 * @covers \MediaWiki\Extension\OpenIDConnect\OpenIDConnect::authenticate
 * @group Database
 */
class AuthenticateTest extends MediaWikiIntegrationTestCase {
	public function addDBDataOnce(): void {
		$user = self::getMutableTestUser()->getUser();
		$user->setName( 'John' );
		$user->setRealName( 'John Doe' );
		$user->setEmail( 'john.doe@example.com' );
		$user->saveSettings();
	}

	private function getClient(
		$config,
		$result,
		$preferred_username = null,
		$realname = null,
		$email = null,
		$subject = null
	) {
		// phpcs:ignore Generic.PHP.NoSilencedErrors.Discouraged
		$client = @$this->createNoOpMock( OpenIDConnectClient::class, [
			'setProviderURL',
			'setIssuer',
			'setClientID',
			'setClientSecret',
			'addScope',
			'setRedirectURL',
			'authenticate',
			'getVerifiedClaims',
			'requestUserInfo',
			'getProviderURL',
			'getAccessToken',
			'getAccessTokenPayload',
			'getIdToken',
			'getIdTokenPayload',
			'getRefreshToken',
			'refreshToken',
			'setWellKnownConfigParameters',
			'setCodeChallengeMethod',
			'setTokenEndpointAuthMethodsSupported',
			'setPrivateKeyJwtGenerator'
		] );
		if ( $result instanceof Exception ) {
			$client->method( 'authenticate' )->willThrowException( $result );
		} else {
			$client->method( 'authenticate' )->willReturn( $result );
		}
		$client->method( 'getVerifiedClaims' )->willReturnCallback(
			static function ( $key ) use ( $realname, $email, $subject ) {
				switch ( $key ) {
					case 'name':
						return $realname;
					case 'email':
						return $email;
					case 'sub':
						return $subject ?? $realname;
				}
			}
		);
		$client->method( 'requestUserInfo' )->willReturnCallback( static function ( $key ) use ( $preferred_username ) {
			switch ( $key ) {
				case 'preferred_username':
					return $preferred_username;
			}
		} );
		$client->method( 'getProviderURL' )->willReturn( $config['data']['providerURL'] );
		$client->method( 'getAccessToken' )->willReturn( 'dummytoken' );
		$client->method( 'getAccessTokenPayload' )->willReturn( [] );
		$client->method( 'getIdTokenPayload' )->willReturn( [] );
		return $client;
	}

	/**
	 * There are no entries in the openid_connect table for this test, so there will
	 * be no matches of existing users unless migration occurs.
	 *
	 * @dataProvider provideAuthenticateSuccess
	 */
	public function testAuthenticateSuccess(
		$testName,
		$config,
		$preferred_username,
		$realname,
		$email,
		$getIdFromTestUser,
		$expectedUsername,
		$expectedRealname,
		$expectedEmail
	) {
		$client = $this->getClient( $config, true, $preferred_username, $realname, $email );

		$services = $this->getServiceContainer();
		$userIdentityLookup = $services->getUserIdentityLookup();
		$oidc = new OpenIDConnect(
			$services->getMainConfig(),
			$services->getAuthManager(),
			$client,
			$userIdentityLookup,
			$services->get( 'UserNameUtils' ),
			$services->get( 'OpenIDConnectStore' ),
			$services->getTitleFactory(),
			$services->getGlobalIdGenerator(),
			$services->getUserFactory()
		);
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $actualRealname, $actualEmail, $errorMessage );

		$this->assertTrue( $result, $testName . ' result' );
		$expectedId = $getIdFromTestUser ? $userIdentityLookup->getUserIdentityByName( 'John' )->getId() : 0;
		$this->assertEquals( $expectedId, $id, $testName . ' id' );
		$this->assertEquals( $expectedUsername, $username, $testName . ' username' );
		$this->assertEquals( $expectedRealname, $actualRealname, $testName . ' real name' );
		$this->assertEquals( $expectedEmail, $actualEmail, $testName . ' email' );
	}

	public static function provideAuthenticateSuccess() {
		yield [
			'New user, preferred username, no conflict',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue'
				]
			],
			'Jane',
			'Jane Smith',
			'jane.smith@example.com',
			false,
			'Jane',
			'Jane Smith',
			'jane.smith@example.com'
		];
		yield [
			'New user, preferred username, no conflict',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'preferredUsernameProcessor' =>
						static fn ( $preferred_username, $attributes ) => strtoupper( $preferred_username ),
					'realnameProcessor' => static fn ( $realName, $attributes ) => strtoupper( $realName ),
					'emailProcessor' => static fn ( $email, $attributes ) => strtoupper( $email )
				]
			],
			'Jane',
			'Jane Smith',
			'jane.smith@example.com',
			false,
			'JANE',
			'JANE SMITH',
			'JANE.SMITH@EXAMPLE.COM'
		];
		yield [
			'New user, list of emails, email processor picks one',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'emailProcessor' => static fn ( $email, $attributes ) => $email[0]
				]
			],
			'Jane',
			'Jane Smith',
			[ 'jane.smith@example.com', 'jsmith@example.org' ],
			false,
			'Jane',
			'Jane Smith',
			'jane.smith@example.com'
		];
		yield [
			'New user, list of emails, no email processor',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue'
				]
			],
			'Jane',
			'Jane Smith',
			[ 'jane.smith@example.com', 'jsmith@example.org' ],
			false,
			'Jane',
			'Jane Smith',
			null
		];
		yield [
			'New user, preferred name, user real name as username (ignored), no conflict',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'userRealNameAsUsername' => true
				]
			],
			'Jane',
			'Jane Smith',
			'jane.smith@example.com',
			false,
			'Jane',
			'Jane Smith',
			'jane.smith@example.com'
		];
		yield [
			'New user, preferred name, user real name as username (ignored), no conflict',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'userEmailNameAsUsername' => true
				]
			],
			'Jane',
			'Jane Smith',
			'jane.smith@example.com',
			false,
			'Jane',
			'Jane Smith',
			'jane.smith@example.com'
		];
		yield [
			'New user, no preferred name, user real name as username, no conflict',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'useRealNameAsUsername' => true
				]
			],
			null,
			'Jane Smith',
			'jane.smith@example.com',
			false,
			'Jane Smith',
			'Jane Smith',
			'jane.smith@example.com'
		];
		yield [
			'New user, no preferred name, user real name as username, no conflict',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'useEmailNameAsUsername' => true
				]
			],
			null,
			'Jane Smith',
			'jane.smith@example.com',
			false,
			'Jane.smith',
			'Jane Smith',
			'jane.smith@example.com'
		];
		yield [
			'New user, no preferred username, no migration',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue'
				]
			],
			null,
			'Jane Smith',
			'jane.smith@example.com',
			false,
			'User',
			'Jane Smith',
			'jane.smith@example.com'
		];
		yield [
			'New user, preferred username, conflict',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue'
				]
			],
			'John',
			'John Doe',
			'john.doe@example.com',
			false,
			'John1',
			'John Doe',
			'john.doe@example.com'
		];
		yield [
			'Migrate by email',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider1.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'migrateUsersByEmail' => true
				]
			],
			'John',
			'John Doe',
			'john.doe@example.com',
			true,
			'John',
			'John Doe',
			'john.doe@example.com'
		];
		yield [
			'Migrate by email uppercase',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider2.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'migrateUsersByEmail' => true
				]
			],
			'John',
			'John Doe',
			'JOHN.DOE@EXAMPLE.COM',
			true,
			'John',
			'John Doe',
			'john.doe@example.com'
		];
		yield [
			'Migrate by username',
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider3.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'migrateUsersByUsername' => true
				]
			],
			'John',
			'John Doe',
			'john.doe@example.com',
			true,
			'John',
			'John Doe',
			'john.doe@example.com'
		];
	}

	public function testAuthenticateFailure() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
				]
			];
		$client = $this->getClient( $config, false );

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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );

		$this->assertFalse( $result, 'authentication failure' );
	}

	public function testAuthenticateSubjectNotString() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
				]
			];
		$client = $this->getClient( $config, true, 'Jane', 'Jane Smith', 'jane.smith@example.com', [ 'a', 'b' ] );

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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );

		$this->assertFalse( $result );
		$this->assertSame( 'The identity provider returned a subject that is not a string', $errorMessage );
	}

	public function testAuthenticateException() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
				]
			];
		$client = $this->getClient(
			$config,
			new OpenIDConnectClientException( 'Error: invalid_scope Description: Invalid scopes' )
		);

		$services = $this->getServiceContainer();
		$session = RequestContext::getMain()->getRequest()->getSession();
		$session->set( 'PluggableAuthLoginReturnToUrl', 'https://wiki.example.com/return' );

		$logger = $this->createMock( LoggerInterface::class );
		$logger->expects( $this->once() )->method( 'error' );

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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );

		$this->assertFalse( $result, 'authentication failure' );
		$this->assertSame(
			'https://wiki.example.com/return',
			$session->get( 'PluggableAuthLoginReturnToUrl' ),
			'session data survives the failure'
		);
		$this->assertSame( 'Error: invalid_scope Description: Invalid scopes', $errorMessage );
	}

	public function testAuthenticateRandomUsername() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
				]
			];
		$client = $this->getClient( $config, true, null, 'Jane Smith', 'jane.smith@example.com' );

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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );
		$this->assertTrue( $result, 'authenticate random username first result' );
		$this->assertStringStartsWith( 'User', $username, 'authenticate random username first username' );

		$config['data']['useRandomUsernames'] = true;
		$client = $this->getClient( $config, true, null, 'Julie Jones', 'julie.jones@example.com' );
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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );
		$this->assertTrue( $result, 'authenticate random username second result' );
		$this->assertStringStartsNotWith( 'User', $username, 'authenticate random username second username' );
	}

	public function testAuthenticateSecondProviderMigration() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider4.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'migrateUsersByEmail' => true
				]
			];
		$client = $this->getClient( $config, true, 'John', 'John Doe', 'john.doe@example.com' );

		$services = $this->getServiceContainer();
		$userIdentityLookup = $services->getUserIdentityLookup();
		$oidc = new OpenIDConnect(
			$services->getMainConfig(),
			$services->getAuthManager(),
			$client,
			$userIdentityLookup,
			$services->get( 'UserNameUtils' ),
			$services->get( 'OpenIDConnectStore' ),
			$services->getTitleFactory(),
			$services->getGlobalIdGenerator(),
			$services->getUserFactory()
		);
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );
		$existingId = $userIdentityLookup->getUserIdentityByName( 'John' )->getId();
		$oidc->saveExtraAttributes( $existingId );

		$config['data']['providerURL'] = 'https://provider5.url.com';
		$client = $this->getClient( $config, true, 'John', 'John Doe', 'john.doe@example.com' );
		$oidc = new OpenIDConnect(
			$services->getMainConfig(),
			$services->getAuthManager(),
			$client,
			$userIdentityLookup,
			$services->get( 'UserNameUtils' ),
			$services->get( 'OpenIDConnectStore' ),
			$services->getTitleFactory(),
			$services->getGlobalIdGenerator(),
			$services->getUserFactory()
		);
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );

		$this->assertTrue( $result, 'authenticate second provider result' );
		$this->assertEquals( $existingId, $id, 'authenticate second provider id' );
	}

	public function testAuthenticateWellKnownConfigParams() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'wellKnownConfigParameters' => [
						'appid' => 'clientIDvalue'
					]
				]
			];
		$client = $this->getClient( $config, true, null, 'Jane Smith', 'jane.smith@example.com' );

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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );
		$this->assertTrue( $result, 'authenticate well known config params result' );
	}

	public function testAuthenticateCodeChallengeMethod() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'codeChallengeMethod' => 'S256'
				]
			];
		$client = $this->getClient( $config, true, null, 'Jane Smith', 'jane.smith@example.com' );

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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );
		$this->assertTrue( $result, 'authenticate code challenge method result' );
	}

	public function testAuthenticateAuthMethods() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
					'authMethods' => [
						'client_secret_basic',
						'client_secret_jwt'
					],
					'privateKeyJwtGenerator' => static fn ( $token_endpoint ) => 'privateKeyJwt'
				]
			];
		$client = $this->getClient( $config, true, null, 'Jane Smith', 'jane.smith@example.com' );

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
		$oidc->init( 'configId', $config );
		$result = $oidc->authenticate( $id, $username, $realname, $email, $errorMessage );
		$this->assertTrue( $result, 'authenticate auth methods result' );
	}

	/**
	 * @covers \MediaWiki\Extension\OpenIDConnect\OpenIDConnect::getAttributes
	 */
	public function testGetAttributesWithOpaqueAccessToken() {
		$config =
			[
				'plugin' => 'OpenIDConnect',
				'data' => [
					'providerURL' => 'https://provider.url.com',
					'clientID' => 'clientIDvalue',
					'clientsecret' => 'clientsecretvalue',
				]
			];
		$client = $this->getClient( $config, true, null, 'Jane Smith', 'jane.smith@example.com' );
		$client->method( 'getRefreshToken' )->willReturn( 'dummyrefreshtoken' );
		$client->method( 'refreshToken' )->willReturn( (object)[] );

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
		$oidc->init( 'configId', $config );
		$oidc->authenticate( $id, $username, $realname, $email, $errorMessage );

		$this->assertSame( [], $oidc->getAttributes( $this->getTestUser()->getUserIdentity() ) );
	}
}
