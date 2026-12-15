<?php

namespace MediaWiki\Extension\OpenIDConnect\Tests;

use MediaWiki\Extension\OpenIDConnect\PreferencesHooks;
use MediaWikiIntegrationTestCase;
use Wikimedia\Timestamp\ConvertibleTimestamp;

/**
 * @covers \MediaWiki\Extension\OpenIDConnect\PreferencesHooks
 * @covers \MediaWiki\Extension\OpenIDConnect\OpenIDConnectStore::getIdentities
 * @group Database
 */
class PreferencesHooksTest extends MediaWikiIntegrationTestCase {

	private function getPreferences( $user ): array {
		$hooks = new PreferencesHooks( $this->getServiceContainer()->getService( 'OpenIDConnectStore' ) );
		$preferences = [];
		$hooks->onGetPreferences( $user, $preferences );
		return $preferences;
	}

	public function testListsIdentities() {
		$user = $this->getTestUser()->getUser();
		$store = $this->getServiceContainer()->getService( 'OpenIDConnectStore' );
		ConvertibleTimestamp::setFakeTime( '20261201120000' );
		$store->saveExtraAttributes( $user->getId(), '<b>subject-b</b>', 'https://b.example.com' );
		$store->saveExtraAttributes( $user->getId(), 'subject-a', 'https://a.example.com' );

		$preferences = $this->getPreferences( $user );

		$this->assertSame( [ 'openidconnect-identities' ], array_keys( $preferences ) );
		$field = $preferences['openidconnect-identities'];
		$this->assertSame( 'info', $field['type'] );
		$this->assertSame( 'personal/openidconnect', $field['section'] );
		$this->assertSame( 3, substr_count( $field['default'], '<tr>' ) );
		$this->assertMatchesRegularExpression(
			'/https:\/\/a\.example\.com.*subject-a.*https:\/\/b\.example\.com/s',
			$field['default']
		);
		$this->assertStringContainsString( '&lt;b>subject-b&lt;/b>', $field['default'] );
		$this->assertStringNotContainsString( '<b>', $field['default'] );
		$this->assertSame( 2, substr_count( $field['default'], '<td>12:00, 1 December 2026</td>' ) );
	}

	public function testIdentityWithoutLinkedTime() {
		$user = $this->getTestUser()->getUser();
		$this->getDb()->newInsertQueryBuilder()
			->insertInto( 'openid_connect' )
			->row( [
				'oidc_user' => $user->getId(),
				'oidc_subject' => 'subject-old',
				'oidc_issuer' => 'https://old.example.com'
			] )
			->caller( __METHOD__ )->execute();

		$this->setUserLang( 'qqx' );
		$store = $this->getServiceContainer()->getService( 'OpenIDConnectStore' );
		$this->assertSame(
			[ [ 'subject' => 'subject-old', 'issuer' => 'https://old.example.com', 'linked' => null ] ],
			$store->getIdentities( $user->getId() )
		);
		$this->assertStringContainsString(
			'<td>subject-old</td><td>(openidconnect-prefs-linked-unknown)</td>',
			$this->getPreferences( $user )['openidconnect-identities']['default']
		);
	}

	public function testNoIdentities() {
		$this->assertSame( [], $this->getPreferences( $this->getTestUser()->getUser() ) );
	}
}
