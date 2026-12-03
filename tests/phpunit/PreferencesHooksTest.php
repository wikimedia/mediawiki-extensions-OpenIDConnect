<?php

namespace MediaWiki\Extension\OpenIDConnect\Tests;

use MediaWiki\Extension\OpenIDConnect\PreferencesHooks;
use MediaWikiIntegrationTestCase;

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
	}

	public function testNoIdentities() {
		$this->assertSame( [], $this->getPreferences( $this->getTestUser()->getUser() ) );
	}
}
