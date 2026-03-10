<?php

namespace MediaWiki\Extension\OpenIDConnect;

use Jumbojett\OpenIDConnectClient;
use MediaWiki\MediaWikiServices;

return [
	'OpenIDConnectClient' =>
		static function ( MediaWikiServices $services ): OpenIDConnectClient {
			return new OpenIDConnectSessionClient( $services->getAuthManager() );
		},
	'OpenIDConnectStore' =>
		static function ( MediaWikiServices $services ): OpenIDConnectStore {
			return new OpenIDConnectStore(
				$services->getDBLoadBalancer()
			);
		},
];
