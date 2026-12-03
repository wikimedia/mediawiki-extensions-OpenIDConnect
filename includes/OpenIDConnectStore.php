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

use Wikimedia\Rdbms\ILoadBalancer;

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
				'oidc_issuer' => $issuer
			],
			__METHOD__
		);
	}

	/**
	 * @param string $subject
	 * @param string $issuer
	 * @return array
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
	 * @return array[] the user's identities, each an array with 'subject' and 'issuer' keys
	 */
	public function getIdentities( int $id ): array {
		$dbr = $this->loadBalancer->getConnection( DB_REPLICA );
		$res = $dbr->newSelectQueryBuilder()
			->select( [ 'oidc_subject', 'oidc_issuer' ] )
			->from( 'openid_connect' )
			->where( [ 'oidc_user' => $id ] )
			->orderBy( [ 'oidc_issuer', 'oidc_subject' ] )
			->caller( __METHOD__ )->fetchResultSet();
		$identities = [];
		foreach ( $res as $row ) {
			$identities[] = [
				'subject' => $row->oidc_subject,
				'issuer' => $row->oidc_issuer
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
	 * @return array
	 */
	public function getMigratedIdByEmail( string $email ): array {
		$dbr = $this->loadBalancer->getConnection( DB_REPLICA );
		switch ( $dbr->getType() ) {
			case 'mysql':
				$query = 'CONVERT(user_email USING utf8mb4)';
				break;
			case 'sqlite':
				$query = 'LOWER(CAST(user_email AS TEXT))';
				break;
			case 'postgres':
				$query = 'LOWER(user_email::text)';
				break;
			default:
				$query = 'LOWER(CAST(user_email AS CHAR))';
		}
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
