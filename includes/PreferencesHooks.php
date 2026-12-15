<?php

namespace MediaWiki\Extension\OpenIDConnect;

use MediaWiki\Context\RequestContext;
use MediaWiki\Html\Html;
use MediaWiki\Preferences\Hook\GetPreferencesHook;

/**
 * @license MIT
 */
class PreferencesHooks implements GetPreferencesHook {
	public function __construct(
		private readonly OpenIDConnectStore $openIDConnectStore,
	) {
	}

	/**
	 * Shows the user's OpenID Connect identities on Special:Preferences.
	 *
	 * @inheritDoc
	 */
	public function onGetPreferences( $user, &$preferences ) {
		$identities = $this->openIDConnectStore->getIdentities( $user->getId() );
		if ( !$identities ) {
			return;
		}
		$language = RequestContext::getMain()->getLanguage();
		$rows = Html::rawElement( 'tr', [],
			Html::element( 'th', [], wfMessage( 'openidconnect-prefs-issuer' )->text() ) .
			Html::element( 'th', [], wfMessage( 'openidconnect-prefs-subject' )->text() ) .
			Html::element( 'th', [], wfMessage( 'openidconnect-prefs-linked' )->text() )
		);
		foreach ( $identities as $identity ) {
			$rows .= Html::rawElement( 'tr', [],
				Html::element( 'td', [], $identity['issuer'] ) .
				Html::element( 'td', [], $identity['subject'] ) .
				Html::element( 'td', [], $identity['linked'] === null ?
					wfMessage( 'openidconnect-prefs-linked-unknown' )->text() :
					$language->userTimeAndDate( $identity['linked'], $user ) )
			);
		}
		$preferences['openidconnect-identities'] = [
			'type' => 'info',
			'raw' => true,
			'section' => 'personal/openidconnect',
			'default' => Html::rawElement( 'table', [ 'class' => 'wikitable' ], $rows ),
		];
	}
}
