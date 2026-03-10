<?php

namespace MediaWiki\Extension\OpenIDConnect;

use Jumbojett\OpenIDConnectClient;
use MediaWiki\Auth\AuthManager;
use MediaWiki\Session\Session;

/**
 * $_SESSION is local to one app server, the MediaWiki session is not.
 *
 * @license MIT
 */
class OpenIDConnectSessionClient extends OpenIDConnectClient {

	public function __construct( private readonly AuthManager $authManager ) {
		parent::__construct();
	}

	private function getSession(): Session {
		return $this->authManager->getRequest()->getSession();
	}

	protected function commitSession() {
		// Runs right before the redirect to the provider, which exits.
		$session = $this->getSession();
		$session->persist();
		$session->save();
	}

	/** @inheritDoc */
	protected function getSessionKey( string $key ) {
		return $this->getSession()->getSecret( $key, false );
	}

	/** @inheritDoc */
	protected function setSessionKey( string $key, $value ) {
		$this->getSession()->setSecret( $key, $value );
	}

	protected function unsetSessionKey( string $key ) {
		$this->getSession()->remove( $key );
	}
}
