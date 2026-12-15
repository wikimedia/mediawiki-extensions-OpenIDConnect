<?php

namespace MediaWiki\Extension\OpenIDConnect;

use MediaWiki\Installer\DatabaseUpdater;
use MediaWiki\Installer\Hook\LoadExtensionSchemaUpdatesHook;

/**
 * @license MIT
 */
class SchemaHooks implements LoadExtensionSchemaUpdatesHook {
	/**
	 * Updates database schema.
	 *
	 * @param DatabaseUpdater $updater database updater
	 */
	public function onLoadExtensionSchemaUpdates( $updater ) {
		$dir = __DIR__ . '/../sql/' . $updater->getDB()->getType() . '/';
		$updater->addExtensionTable( 'openid_connect', $dir . 'OpenIDConnect.sql' );
		$updater->addExtensionField( 'openid_connect', 'oidc_id', $dir . 'ChangePrimaryKey.sql' );
		$updater->addExtensionField( 'openid_connect', 'oidc_linked', $dir . 'AddLinked.sql' );
	}
}
