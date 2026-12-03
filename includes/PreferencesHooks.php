<?php
/*
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

namespace MediaWiki\Extension\OpenIDConnect;

use MediaWiki\Html\Html;
use MediaWiki\Preferences\Hook\GetPreferencesHook;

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
		$rows = Html::rawElement( 'tr', [],
			Html::element( 'th', [], wfMessage( 'openidconnect-prefs-issuer' )->text() ) .
			Html::element( 'th', [], wfMessage( 'openidconnect-prefs-subject' )->text() )
		);
		foreach ( $identities as $identity ) {
			$rows .= Html::rawElement( 'tr', [],
				Html::element( 'td', [], $identity['issuer'] ) .
				Html::element( 'td', [], $identity['subject'] )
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
