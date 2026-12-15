<?php

namespace MediaWiki\Extension\OpenIDConnect;

use Wikimedia\Rdbms\ILoadBalancer;

/**
 * @license MIT
 */
class OpenIDConnectStore {
	public function __construct(
		private readonly ILoadBalancer $loadBalancer,
	) {
	}

	/**
	 * @param int $id user id
	 * @param string $subject
	 * @param string $issuer
	 */
	public function saveExtraAttributes( int $id, string $subject, string $issuer ): void {
		$dbw = $this->loadBalancer->getConnection( DB_PRIMARY );
		$dbw->insert(
			'openid_connect',
			[
				'oidc_user' => $id,
				'oidc_subject' => $subject,
				'oidc_issuer' => $issuer,
				'oidc_linked' => $dbw->timestamp()
			],
			__METHOD__
		);
	}

	/**
	 * @param string $subject
	 * @param string $issuer
	 * @return array{0: ?int, 1: ?string}
	 */
	public function findUser( string $subject, string $issuer ): array {
		$dbr = $this->loadBalancer->getConnection( DB_REPLICA );
		$row = $dbr->newSelectQueryBuilder()
			->select(
				[
					'user_id',
					'user_name'
				]
			)
			->from( 'user' )
			->join(
				'openid_connect',
				null,
				'user_id=oidc_user'
			)
			->where(
				[
					'oidc_subject' => $subject,
					'oidc_issuer' => $issuer
				]
			)
			->caller( __METHOD__ )->fetchRow();
		if ( $row === false ) {
			return [ null, null ];
		} else {
			return [ $row->user_id, $row->user_name ];
		}
	}

	/**
	 * @param int $id user id
	 * @return array[] the user's identities, each an array with 'subject', 'issuer' and
	 *  'linked' keys; 'linked' is null for identities linked before it was recorded
	 */
	public function getIdentities( int $id ): array {
		$dbr = $this->loadBalancer->getConnection( DB_REPLICA );
		$res = $dbr->newSelectQueryBuilder()
			->select( [ 'oidc_subject', 'oidc_issuer', 'oidc_linked' ] )
			->from( 'openid_connect' )
			->where( [ 'oidc_user' => $id ] )
			->orderBy( [ 'oidc_issuer', 'oidc_subject' ] )
			->caller( __METHOD__ )->fetchResultSet();
		$identities = [];
		foreach ( $res as $row ) {
			$identities[] = [
				'subject' => $row->oidc_subject,
				'issuer' => $row->oidc_issuer,
				'linked' => $row->oidc_linked === null ? null : wfTimestamp( TS_MW, $row->oidc_linked )
			];
		}
		return $identities;
	}

	/**
	 * @param string $username
	 * @return string|null
	 */
	public function getMigratedIdByUserName( string $username ): ?string {
		$dbr = $this->loadBalancer->getConnection( DB_REPLICA );
		$row = $dbr->newSelectQueryBuilder()
			->select(
				[
					'user_id'
				]
			)
			->from( 'user' )
			->where(
				[
					'user_name' => $username
				]
			)
			->caller( __METHOD__ )->fetchRow();
		if ( $row !== false ) {
			return $row->user_id;
		}
		return null;
	}

	/**
	 * @param string $email
	 * @return array{0: ?int, 1: ?string, 2: string}
	 */
	public function getMigratedIdByEmail( string $email ): array {
		$dbr = $this->loadBalancer->getConnection( DB_REPLICA );
		$query = match ( $dbr->getType() ) {
			'mysql' => 'CONVERT(user_email USING utf8mb4)',
			'sqlite' => 'LOWER(CAST(user_email AS TEXT))',
			'postgres' => 'LOWER(user_email::text)',
			default => 'LOWER(CAST(user_email AS CHAR))',
		};
		$row = $dbr->newSelectQueryBuilder()
			->select(
				[
					'user_id',
					'user_name',
					'user_email'
				]
			)
			->from( 'user' )
			->where(
				[
					$query => strtolower( $email )
				]
			)
			// if multiple matching accounts, use the oldest one
			->orderBy( 'user_registration' )
			->caller( __METHOD__ )->fetchRow();
		if ( $row !== false ) {
			return [ $row->user_id, $row->user_name, $row->user_email ];
		}
		return [ null, null, $email ];
	}
}
