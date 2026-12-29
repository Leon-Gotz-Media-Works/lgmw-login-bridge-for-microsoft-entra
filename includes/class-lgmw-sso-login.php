<?php
defined( 'ABSPATH' ) || exit;

/**
 * wp-login.php integration: button, start, callback, confirmation code, password lock.
 *
 * Start:    wp-login.php?action=lgmw-sso-start
 * Callback: wp-login.php?action=lgmw-sso   (this is the redirect URI in Entra)
 * Code:     wp-login.php?action=lgmw-sso-confirm
 */
class LGMW_SSO_Login {

	const COOKIE    = 'lgmw_sso_state';
	const STATE_TTL = 600;

	const CONFIRM_COOKIE = 'lgmw_sso_confirm';
	const CODE_TTL       = 900;
	const CODE_TRIES     = 5;
	const CODE_MAILS     = 5; // per account and hour

	/** @var string Error code to show on the login screen. */
	private static $error = '';

	public static function init() {
		add_action( 'login_form_lgmw-sso-start', array( __CLASS__, 'start' ) );
		add_action( 'login_form_lgmw-sso', array( __CLASS__, 'callback' ) );
		add_action( 'login_form_lgmw-sso-confirm', array( __CLASS__, 'confirm' ) );
		add_filter( 'login_message', array( __CLASS__, 'button' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'styles' ) );
		add_filter( 'wp_login_errors', array( __CLASS__, 'show_error' ) );
		add_filter( 'wp_login_errors', array( __CLASS__, 'same_answer' ), 5 );
		add_action( 'lost_password', array( __CLASS__, 'same_answer_reset' ) );

		add_filter( 'authenticate', array( __CLASS__, 'block_password' ), 40, 3 );
		add_filter( 'allow_password_reset', array( __CLASS__, 'allow_reset' ), 10, 2 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'allow_app_passwords' ), 10, 2 );
	}

	// ---- login screen --------------------------------------------------

	public static function button( $message ) {
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : 'login'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! in_array( $action, array( 'login', 'lgmw-sso', 'lgmw-sso-start' ), true ) || ! LGMW_SSO_Settings::ready() ) {
			return $message;
		}
		$args = array( 'action' => 'lgmw-sso-start' );
		if ( ! empty( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$args['redirect_to'] = wp_validate_redirect( esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ), '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
		$url = add_query_arg( array_map( 'rawurlencode', array_filter( $args ) ), wp_login_url() );

		$html  = '<div class="lgmw-sso">';
		$html .= '<a class="button button-large lgmw-sso-button" href="' . esc_url( $url ) . '">';
		$html .= '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 21 21"><rect x="1" y="1" width="9" height="9" fill="#f25022"/><rect x="11" y="1" width="9" height="9" fill="#7fba00"/><rect x="1" y="11" width="9" height="9" fill="#00a4ef"/><rect x="11" y="11" width="9" height="9" fill="#ffb900"/></svg>';
		$html .= '<span>' . esc_html( LGMW_SSO_Settings::button_text() ) . '</span></a>';
		$html .= '<p class="lgmw-sso-or"><span>' . esc_html__( 'or with password', 'lgmw-login-bridge-for-microsoft-entra' ) . '</span></p>';
		$html .= '</div>';
		return $html . $message;
	}

	public static function styles() {
		if ( ! LGMW_SSO_Settings::ready() ) {
			return;
		}
		$css = '.lgmw-sso{margin:0 0 16px}'
			. '.lgmw-sso-button{display:flex!important;align-items:center;justify-content:center;gap:10px;width:100%;box-sizing:border-box}'
			. '.lgmw-sso-or{position:relative;text-align:center;margin:16px 0 0;color:#50575e;font-size:13px}'
			. '.lgmw-sso-or:before{content:"";position:absolute;left:0;right:0;top:50%;border-top:1px solid #dcdcde}'
			. '.lgmw-sso-or span{position:relative;background:#f0f0f1;padding:0 8px}';
		wp_add_inline_style( 'login', $css );
	}

	public static function show_error( $errors ) {
		if ( '' !== self::$error ) {
			$errors->add( 'lgmw_sso', esc_html( self::message( self::$error ) ) );
		}
		return $errors;
	}

	public static function message( $code ) {
		switch ( $code ) {
			case 'not_ready':
				return __( 'Sign-in with Microsoft is not set up on this site.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'state':
			case 'expired':
				return __( 'The sign-in took too long or was started in another window. Please try again.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'cancelled':
				return __( 'The sign-in with Microsoft was cancelled.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'consent':
				return __( 'Microsoft asks for an administrator to approve this app first. Please contact your administrator.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'throttled':
				return __( 'Too many failed attempts. Please wait a few minutes.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'unreachable':
				return __( 'Microsoft could not be reached. Please try again later.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'not_registered':
				return __( 'Your Microsoft account is not linked to an account on this site. Please contact your administrator.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'email_exists':
				return __( 'There is already an account with your e-mail address. Sign in once with your password and link it to Microsoft in your profile.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'email_conflict':
				return __( 'Your Microsoft user name and your e-mail address belong to different accounts on this site. Please contact your administrator.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'no_group':
				return __( 'Your Microsoft account has no access to this site.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'no_site_access':
				return __( 'Your account has no access to this site.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'groups_failed':
				return __( 'Your group memberships could not be checked. Please try again later.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'password_blocked':
				return __( 'The sign-in did not work. If your account is linked with Microsoft, please use "Sign in with Microsoft".', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'reset':
				return __( 'If there is an account with these details, an e-mail with a link has been sent. Accounts that have to sign in with Microsoft get no e-mail.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'already_linked':
				return __( 'This Microsoft account is already linked to another user.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'guest':
				return __( 'Guest accounts from other organizations cannot sign in here.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'code_wrong':
				return __( 'The code is not correct. Please check the e-mail and try again.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'code_expired':
				return __( 'The code has expired or was entered wrongly too often. Please sign in with Microsoft again to get a new one.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'code_limit':
				return __( 'Too many codes were requested for this account. Please try again in an hour.', 'lgmw-login-bridge-for-microsoft-entra' );
			case 'mail_failed':
				return __( 'The e-mail with the confirmation code could not be sent. Please contact your administrator.', 'lgmw-login-bridge-for-microsoft-entra' );
			default:
				return __( 'Sign-in with Microsoft failed.', 'lgmw-login-bridge-for-microsoft-entra' );
		}
	}

	// ---- start ---------------------------------------------------------

	public static function start() {
		if ( ! LGMW_SSO_Settings::ready() ) {
			self::$error = 'not_ready';
			return;
		}
		$redirect = '';
		if ( ! empty( $_GET['redirect_to'] ) && is_string( $_GET['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$redirect = wp_validate_redirect( esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ), '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
		self::begin( 'login', array( 'redirect' => $redirect ) );
	}

	/**
	 * Send the browser to Microsoft. $mode: login | link | groups.
	 *
	 * What the callback needs travels in an encrypted cookie. Nothing is written
	 * to the database, so clicking the button cannot fill it.
	 */
	public static function begin( $mode, array $data = array() ) {
		$state    = LGMW_SSO_Client::b64url( random_bytes( 32 ) );
		$nonce    = LGMW_SSO_Client::b64url( random_bytes( 32 ) );
		$verifier = LGMW_SSO_Client::b64url( random_bytes( 48 ) );
		$scope    = 'groups' === $mode ? LGMW_SSO_Client::SCOPE_GROUPS : LGMW_SSO_Client::SCOPE_LOGIN;

		if ( isset( $data['redirect'] ) && strlen( $data['redirect'] ) > 1500 ) {
			$data['redirect'] = ''; // Browsers drop cookies over 4 KB.
		}
		$cookie = LGMW_SSO_Settings::seal( array_merge( $data, array(
			'state'    => $state,
			'mode'     => $mode,
			'nonce'    => $nonce,
			'verifier' => $verifier,
			'scope'    => $scope,
			'user'     => get_current_user_id(),
			'blog'     => get_current_blog_id(),
			'until'    => time() + self::STATE_TTL,
		) ) );

		self::set_cookie( self::COOKIE, $cookie, self::STATE_TTL );

		nocache_headers();
		wp_redirect( LGMW_SSO_Client::authorize_url( $state, $nonce, $verifier, $scope ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- fixed Microsoft host
		exit;
	}

	private static function set_cookie( $name, $value, $ttl ) {
		$_COOKIE[ $name ] = $value;
		setcookie( $name, $value, array(
			'expires'  => time() + $ttl,
			'path'     => SITECOOKIEPATH,
			'domain'   => COOKIE_DOMAIN,
			'secure'   => is_ssl(),
			'httponly' => true,
			'samesite' => 'Lax',
		) );
	}

	private static function clear_cookie( $name = self::COOKIE ) {
		self::set_cookie( $name, '', -YEAR_IN_SECONDS );
		unset( $_COOKIE[ $name ] );
	}

	// ---- callback ------------------------------------------------------

	public static function callback() {
		nocache_headers();

		if ( ! LGMW_SSO_Settings::app_complete() ) {
			self::clear_cookie();
			self::$error = 'not_ready';
			return;
		}
		if ( self::throttled() ) {
			self::$error = 'throttled';
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- state + cookie take the nonce's role here.
		$state  = isset( $_GET['state'] ) && is_string( $_GET['state'] ) ? sanitize_text_field( wp_unslash( $_GET['state'] ) ) : '';
		$cookie = isset( $_COOKIE[ self::COOKIE ] ) && is_string( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : '';
		self::clear_cookie();

		// Without a valid state nobody started this sign-in here. Neither logged
		// nor counted: such requests can come from anywhere and cost nothing.
		$data = '' === $cookie || strlen( $cookie ) > 4096 ? null : LGMW_SSO_Settings::unseal( $cookie );
		if ( '' === $state || ! $data || ! hash_equals( (string) $data['state'], $state ) || get_current_blog_id() !== (int) $data['blog'] ) {
			self::$error = 'state';
			return;
		}
		if ( (int) $data['until'] < time() ) {
			self::$error = 'expired';
			return;
		}

		if ( isset( $_GET['error'] ) ) {
			$err = sanitize_key( wp_unslash( $_GET['error'] ) );
			if ( 'access_denied' === $err ) {
				self::$error = 'cancelled';
				return;
			}
			return self::fail( in_array( $err, array( 'consent_required', 'interaction_required' ), true ) ? 'consent' : 'failed', 'ms:' . $err );
		}
		$code = isset( $_GET['code'] ) && is_string( $_GET['code'] ) ? sanitize_text_field( wp_unslash( $_GET['code'] ) ) : '';
		// phpcs:enable
		if ( '' === $code || strlen( $code ) > 4096 || ( 'groups' !== $data['mode'] && ! LGMW_SSO_Settings::ready() ) ) {
			return self::fail( 'failed', 'no_code' );
		}

		$tokens = LGMW_SSO_Client::redeem_code( $code, $data['verifier'], $data['scope'] );
		if ( is_wp_error( $tokens ) ) {
			return self::fail_microsoft( 'token', $tokens->get_error_message() );
		}
		$app    = LGMW_SSO_Settings::app();
		$claims = LGMW_SSO_JWT::verify_id_token( $tokens['id_token'], $app['tenant_id'], $app['client_id'], $data['nonce'] );
		if ( is_wp_error( $claims ) ) {
			return self::fail_microsoft( 'id_token', $claims->get_error_message() );
		}
		$access = isset( $tokens['access_token'] ) && is_string( $tokens['access_token'] ) ? $tokens['access_token'] : '';

		switch ( $data['mode'] ) {
			case 'link':
				return self::finish_link( $claims, $data );
			case 'groups':
				return self::finish_groups( $access, $data );
			default:
				return self::finish_login( $claims, $access, $data );
		}
	}

	private static function finish_login( array $claims, $access, array $data ) {
		$oid  = strtolower( $claims['oid'] );
		$tid  = strtolower( $claims['tid'] );
		$site = LGMW_SSO_Settings::site();

		if ( LGMW_SSO_Accounts::is_guest( $claims ) && ! $site['allow_guests'] ) {
			return self::fail( 'guest', 'guest' );
		}

		$hits = null;
		if ( $site['groups'] ) {
			if ( '' === $access ) {
				return self::fail( 'groups_failed', 'no_access_token' );
			}
			$hits = LGMW_SSO_Client::member_of( $access, array_column( $site['groups'], 0 ) );
			if ( is_wp_error( $hits ) ) {
				return self::fail( 'groups_failed', 'graph:' . $hits->get_error_message() );
			}
		}
		$matched = false;
		$role    = LGMW_SSO_Accounts::role_from_groups( $hits, $matched );

		$user_id = LGMW_SSO_Accounts::find_linked( $oid, $tid );
		if ( $user_id < 0 ) {
			return self::fail( 'failed', 'duplicate_link' );
		}

		$by_email = false;
		if ( ! $user_id ) {
			$found = LGMW_SSO_Accounts::match_by_email( $claims, $role );
			if ( is_wp_error( $found ) ) {
				return self::fail( 'email_conflict', $found->get_error_message() );
			}
			$user_id  = $found;
			$by_email = (bool) $user_id;
		}

		if ( ! $user_id ) {
			if ( ! $site['auto_create'] || ! LGMW_SSO_Accounts::creation_allowed() ) {
				$why = LGMW_SSO_Accounts::skipped();
				if ( '' === $why ) {
					$why = $site['auto_create'] ? 'network_no_new_users' : 'unknown_user';
				}
				return self::fail( 'not_registered', $why );
			}
			if ( null === $role ) {
				return self::fail( 'no_group', 'new_user' );
			}
			// Ask before creating anything; the account does not exist yet, so the user has the ID 0.
			$blocked = self::refused( new WP_User(), $claims );
			if ( $blocked ) {
				return self::fail( 'no_site_access', 'new_user:' . $blocked );
			}
			$new = LGMW_SSO_Accounts::create( $claims, '' === $role ? LGMW_SSO_Accounts::default_role() : $role );
			if ( is_wp_error( $new ) ) {
				$taken = 'email_exists' === $new->get_error_message();
				return self::fail( $taken ? 'email_exists' : 'failed', 'create:' . $new->get_error_message() . ( $taken ? ':' . (int) $new->get_error_data() : '' ) );
			}
			$user_id = $new;
			LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'created', LGMW_SSO_Accounts::upn( $claims ) );
			LGMW_SSO_Log::add( 'created', $user_id );
		}

		$user    = get_userdata( $user_id );
		$blocked = $user ? self::refused( $user, $claims ) : 'no_user';
		if ( $blocked ) {
			return self::fail( 'no_site_access', $blocked, $user_id );
		}

		if ( $by_email ) {
			// Administrators keep their role without a group, but are not linked without one.
			if ( null === $role ) {
				return self::fail( 'no_group', 'link', $user_id );
			}
			// The address alone does not show whose account this is. Nothing is linked
			// and nobody is signed in before the code sent to it comes back.
			return self::ask_for_code( $user, $claims, $role, $matched, (string) ( $data['redirect'] ?? '' ) );
		}
		if ( empty( $new ) ) {
			$ok = LGMW_SSO_Accounts::apply_role( $user_id, $role, $matched );
			if ( is_wp_error( $ok ) ) {
				return self::fail( $ok->get_error_message(), 'role', $user_id );
			}
		}
		self::sign_in( $user_id, (string) ( $data['redirect'] ?? '' ) );
	}

	/**
	 * The identity is settled: Microsoft confirmed it and it is linked to this
	 * account. Core's own sign-in functions, so that other plugins see it.
	 */
	private static function sign_in( $user_id, $requested ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return self::fail( 'failed', 'no_user' );
		}

		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID, false, is_ssl() );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook
		LGMW_SSO_Log::add( 'login', $user->ID );
		LGMW_SSO_Settings::remember_redirect_uri();

		$to        = '' !== $requested ? $requested : admin_url();
		$to        = apply_filters( 'login_redirect', $to, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook
		if ( ( empty( $to ) || admin_url() === $to ) && ! $user->has_cap( 'edit_posts' ) ) {
			$to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
		}
		wp_safe_redirect( $to );
		exit;
	}

	// ---- confirmation code -------------------------------------------------
	// Linking by e-mail address: Microsoft vouches for the address, but not for who
	// has used the WordPress account so far. A code goes to that address. It only
	// works in the browser that just signed in with Microsoft (encrypted cookie),
	// so it takes both the Microsoft account and the mailbox.

	private static function ask_for_code( WP_User $user, array $claims, $role, $matched, $redirect ) {
		if ( ! is_email( $user->user_email ) ) {
			return self::fail( 'not_registered', 'no_address', $user->ID );
		}
		if ( ! self::code_mail_allowed( $user->ID ) ) {
			return self::fail( 'code_limit', 'mails', $user->ID );
		}
		$upn  = LGMW_SSO_Accounts::upn( $claims );
		$code = str_pad( (string) random_int( 0, 99999999 ), 8, '0', STR_PAD_LEFT );
		$key  = LGMW_SSO_Client::b64url( random_bytes( 32 ) );
		update_user_meta( $user->ID, LGMW_SSO_Accounts::META_PENDING, array(
			'hash'  => self::code_hash( $code, $key ),
			'until' => time() + self::CODE_TTL,
			'tries' => 0,
		) );
		if ( ! self::mail_code( $user, $code, $upn ) ) {
			delete_user_meta( $user->ID, LGMW_SSO_Accounts::META_PENDING );
			return self::fail( 'mail_failed', 'code', $user->ID );
		}
		self::set_cookie( self::CONFIRM_COOKIE, LGMW_SSO_Settings::seal( array(
			'user'     => $user->ID,
			'key'      => $key,
			'oid'      => strtolower( $claims['oid'] ),
			'tid'      => strtolower( $claims['tid'] ),
			'upn'      => $upn,
			'addr'     => strtolower( $user->user_email ),
			'role'     => (string) $role,
			'matched'  => (bool) $matched,
			'redirect' => strlen( $redirect ) > 1500 ? '' : $redirect,
			'blog'     => get_current_blog_id(),
			'until'    => time() + self::CODE_TTL,
		) ), self::CODE_TTL );
		LGMW_SSO_Log::add( 'code_sent', $user->ID );
		wp_safe_redirect( add_query_arg( 'action', 'lgmw-sso-confirm', wp_login_url() ) );
		exit;
	}

	private static function code_hash( $code, $key ) {
		return hash_hmac( 'sha256', $code . '|' . $key, wp_salt( 'auth' ) );
	}

	/** So that signing in again and again cannot fill someone's mailbox. */
	private static function code_mail_allowed( $user_id ) {
		$k = 'lgmw_sso_codes_' . (int) $user_id;
		$v = get_site_transient( $k );
		if ( ! is_array( $v ) || (int) $v['until'] <= time() ) {
			$v = array( 'n' => 0, 'until' => time() + HOUR_IN_SECONDS );
		}
		if ( (int) $v['n'] >= self::CODE_MAILS ) {
			return false;
		}
		$v['n'] = (int) $v['n'] + 1;
		set_site_transient( $k, $v, max( 1, (int) $v['until'] - time() ) );
		return true;
	}

	private static function mail_code( WP_User $user, $code, $upn ) {
		$switched = switch_to_user_locale( $user->ID );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Your confirmation code', 'lgmw-login-bridge-for-microsoft-entra' ), $site );
		$lines   = array(
			/* translators: %s: name of the person */
			sprintf( __( 'Hello %s,', 'lgmw-login-bridge-for-microsoft-entra' ), $user->display_name ),
			/* translators: 1: Microsoft user name, 2: site name, 3: WordPress user name */
			sprintf( __( 'someone signed in with the Microsoft account %1$s on %2$s. To link it with your account "%3$s", enter this code on the page that asks for it:', 'lgmw-login-bridge-for-microsoft-entra' ), '' !== $upn ? $upn : '-', $site, $user->user_login ),
			substr( $code, 0, 4 ) . ' ' . substr( $code, 4 ),
			__( 'The code is valid for 15 minutes. If this was not you, ignore this e-mail: nothing is linked without the code. Do not pass the code on to anyone.', 'lgmw-login-bridge-for-microsoft-entra' ),
			home_url( '/' ),
		);
		$sent = wp_mail( $user->user_email, $subject, implode( "\n\n", $lines ) );
		if ( $switched ) {
			restore_previous_locale();
		}
		return (bool) $sent;
	}

	public static function confirm() {
		nocache_headers();
		if ( self::throttled() ) {
			self::$error = 'throttled';
			return;
		}
		$cookie = isset( $_COOKIE[ self::CONFIRM_COOKIE ] ) && is_string( $_COOKIE[ self::CONFIRM_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::CONFIRM_COOKIE ] ) ) : '';
		$data   = '' === $cookie || strlen( $cookie ) > 4096 ? null : LGMW_SSO_Settings::unseal( $cookie );
		if ( ! $data || empty( $data['user'] ) || empty( $data['key'] ) || get_current_blog_id() !== (int) ( $data['blog'] ?? 0 ) || (int) ( $data['until'] ?? 0 ) < time() ) {
			self::clear_cookie( self::CONFIRM_COOKIE );
			self::$error = '' === $cookie ? 'state' : 'code_expired';
			return;
		}
		$user_id = (int) $data['user'];

		if ( ! isset( $_POST['code'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nothing is processed here
			return self::confirm_form();
		}
		if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'lgmw_sso_confirm' ) ) {
			return self::confirm_form( 'code_wrong' );
		}
		$pending = get_user_meta( $user_id, LGMW_SSO_Accounts::META_PENDING, true );
		if ( ! is_array( $pending ) || empty( $pending['hash'] ) || (int) $pending['until'] < time() || (int) $pending['tries'] >= self::CODE_TRIES ) {
			return self::end_confirm( $user_id, 'code_expired', 'code_gone' );
		}
		// The try is taken before the code is looked at, so that requests sent at the
		// same moment cannot share one.
		if ( ! self::take_try( $user_id, $pending ) ) {
			self::count_failure();
			return self::confirm_form( 'code_wrong' );
		}
		$code = isset( $_POST['code'] ) && is_string( $_POST['code'] ) ? preg_replace( '/\D/', '', sanitize_text_field( wp_unslash( $_POST['code'] ) ) ) : '';
		if ( ! hash_equals( (string) $pending['hash'], self::code_hash( $code, (string) $data['key'] ) ) ) {
			self::count_failure();
			if ( (int) $pending['tries'] + 1 >= self::CODE_TRIES ) {
				return self::end_confirm( $user_id, 'code_expired', 'code_tries' );
			}
			return self::confirm_form( 'code_wrong' );
		}
		delete_user_meta( $user_id, LGMW_SSO_Accounts::META_PENDING );
		self::clear_cookie( self::CONFIRM_COOKIE );
		self::finish_confirmed( $user_id, $data );
		self::confirm_failed();
	}

	/** Counts one try. False if another request changed the entry in between. */
	private static function take_try( $user_id, array $pending ) {
		global $wpdb;
		$next          = $pending;
		$next['tries'] = (int) $pending['tries'] + 1;
		// Compare and swap, update_user_meta() cannot do that. The row is found by user_id.
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value
		$done = $wpdb->update(
			$wpdb->usermeta,
			array( 'meta_value' => maybe_serialize( $next ) ),
			array( 'user_id' => $user_id, 'meta_key' => LGMW_SSO_Accounts::META_PENDING, 'meta_value' => maybe_serialize( $pending ) )
		);
		// phpcs:enable
		wp_cache_delete( $user_id, 'user_meta' );
		return 1 === $done;
	}

	private static function end_confirm( $user_id, $code, $detail ) {
		delete_user_meta( $user_id, LGMW_SSO_Accounts::META_PENDING );
		self::clear_cookie( self::CONFIRM_COOKIE );
		self::fail( $code, $detail, $user_id );
		self::confirm_failed();
	}

	/**
	 * Own page for a refusal after the form was sent. Left to wp-login.php, the
	 * request would count as a login attempt with an empty user name.
	 */
	private static function confirm_failed() {
		if ( '' === self::$error || ! function_exists( 'login_header' ) ) {
			return;
		}
		$errors = new WP_Error();
		$errors->add( 'lgmw_sso', esc_html( self::message( self::$error ) ) );
		login_header( __( 'Confirm your account', 'lgmw-login-bridge-for-microsoft-entra' ), '', $errors );
		echo '<p id="nav"><a href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to the login page', 'lgmw-login-bridge-for-microsoft-entra' ) . '</a></p>';
		login_footer();
		exit;
	}

	/**
	 * The code was right. Up to 15 minutes have passed since the sign-in with
	 * Microsoft, so everything that decided about the link is asked again.
	 */
	private static function finish_confirmed( $user_id, array $data ) {
		$user = get_userdata( $user_id );
		$oid  = (string) ( $data['oid'] ?? '' );
		$tid  = (string) ( $data['tid'] ?? '' );
		$upn  = (string) ( $data['upn'] ?? '' );
		$role = (string) ( $data['role'] ?? '' );
		if ( ! $user || ! LGMW_SSO_Settings::ready() || ! LGMW_SSO_Settings::email_linking() || ! LGMW_SSO_Settings::is_guid( $oid ) || strtolower( LGMW_SSO_Settings::app()['tenant_id'] ) !== $tid ) {
			return self::fail( 'not_registered', 'confirm_settings', $user_id );
		}
		if ( 0 !== strcasecmp( (string) ( $data['addr'] ?? '' ), (string) $user->user_email ) ) {
			return self::fail( 'not_registered', 'confirm_address', $user_id );
		}
		if ( 0 !== LGMW_SSO_Accounts::find_linked( $oid, $tid ) ) {
			return self::fail( 'already_linked', 'confirm_taken', $user_id );
		}
		$why = LGMW_SSO_Accounts::why_not_by_email( $user_id, $role );
		if ( '' !== $why ) {
			return self::fail( 'not_registered', 'confirm:' . $why, $user_id );
		}
		$blocked = self::refused( $user, array( 'oid' => $oid, 'tid' => $tid, 'preferred_username' => $upn ) );
		if ( $blocked ) {
			return self::fail( 'no_site_access', $blocked, $user_id );
		}
		$ok = LGMW_SSO_Accounts::apply_role( $user_id, $role, ! empty( $data['matched'] ) );
		if ( is_wp_error( $ok ) ) {
			return self::fail( $ok->get_error_message(), 'role', $user_id );
		}
		LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'email', $upn );
		LGMW_SSO_Log::add( 'linked_email', $user_id );
		if ( self::password_locked( $user_id ) ) {
			// From now on only Microsoft counts: end sessions started with the password.
			WP_Session_Tokens::get_instance( $user_id )->destroy_all();
		}
		self::mail_linked( $user_id, true );
		self::sign_in( $user_id, (string) ( $data['redirect'] ?? '' ) );
	}

	/** The page that asks for the code. Only wp-login.php can draw it. */
	private static function confirm_form( $error = '' ) {
		self::$error = $error;
		if ( ! function_exists( 'login_header' ) ) {
			return;
		}
		$errors = new WP_Error();
		if ( '' !== $error ) {
			$errors->add( 'lgmw_sso', esc_html( self::message( $error ) ) );
		}
		login_header( __( 'Confirm your account', 'lgmw-login-bridge-for-microsoft-entra' ), '', $errors );
		echo '<form name="lgmw-sso-confirm" id="lgmw-sso-confirm" action="' . esc_url( add_query_arg( 'action', 'lgmw-sso-confirm', wp_login_url() ) ) . '" method="post">';
		echo '<p>' . esc_html__( 'There is already an account with your e-mail address on this site. We have sent a code to that address. Enter it here to link the account with your Microsoft account.', 'lgmw-login-bridge-for-microsoft-entra' ) . '</p>';
		echo '<p style="margin-top:16px"><label for="lgmw-sso-code">' . esc_html__( 'Code from the e-mail', 'lgmw-login-bridge-for-microsoft-entra' ) . '</label>';
		echo '<input type="text" name="code" id="lgmw-sso-code" class="input" size="20" maxlength="12" inputmode="numeric" autocomplete="one-time-code" required></p>';
		wp_nonce_field( 'lgmw_sso_confirm' );
		echo '<p class="submit"><input type="submit" class="button button-primary button-large" value="' . esc_attr__( 'Link account', 'lgmw-login-bridge-for-microsoft-entra' ) . '"></p>';
		echo '</form>';
		echo '<p id="nav"><a href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Cancel', 'lgmw-login-bridge-for-microsoft-entra' ) . '</a></p>';
		login_footer( 'lgmw-sso-code' );
		exit;
	}

	private static function finish_link( array $claims, array $data ) {
		$user_id = get_current_user_id();
		if ( ! $user_id || (int) $data['user'] !== $user_id ) {
			return self::fail( 'state', 'link_user_mismatch' );
		}
		if ( LGMW_SSO_Accounts::is_guest( $claims ) && ! LGMW_SSO_Settings::site()['allow_guests'] ) {
			return self::fail( 'guest', 'link_guest', $user_id );
		}
		$oid   = strtolower( $claims['oid'] );
		$tid   = strtolower( $claims['tid'] );
		$other = LGMW_SSO_Accounts::find_linked( $oid, $tid );
		if ( 0 !== $other && $other !== $user_id ) {
			return self::fail( 'already_linked', 'link_taken', $user_id );
		}
		LGMW_SSO_Accounts::link( $user_id, $oid, $tid, 'self', LGMW_SSO_Accounts::upn( $claims ) );
		LGMW_SSO_Log::add( 'linked', $user_id );
		LGMW_SSO_Settings::remember_redirect_uri();
		if ( self::password_locked( $user_id ) ) {
			// From now on only Microsoft counts: end sessions started with the password.
			wp_destroy_other_sessions();
		}
		self::mail_linked( $user_id );
		wp_safe_redirect( add_query_arg( 'lgmw-sso', 'linked', admin_url( 'profile.php' ) ) );
		exit;
	}

	private static function finish_groups( $access, array $data ) {
		$user_id = get_current_user_id();
		if ( ! $user_id || (int) $data['user'] !== $user_id || ! current_user_can( 'manage_options' ) ) {
			return self::fail( 'state', 'groups_user_mismatch' );
		}
		$found = '' === $access ? new WP_Error( 'lgmw_sso_graph', 'no_access_token' ) : LGMW_SSO_Client::search_groups( $access, (string) ( $data['term'] ?? '' ) );
		set_transient( 'lgmw_sso_found_' . $user_id, is_wp_error( $found ) ? array( 'error' => $found->get_error_message() ) : array( 'groups' => $found ), 15 * MINUTE_IN_SECONDS );
		wp_safe_redirect( add_query_arg( 'lgmw-sso-found', '1', LGMW_SSO_Settings::page_url() ) );
		exit;
	}

	/**
	 * Checks core runs in the authenticate filter, which a sign-in through
	 * Microsoft never passes: accounts marked as spam on a network, and
	 * anything another plugin refuses via lgmw_sso_allow_login.
	 *
	 * @return string '' if the user may sign in, else a short reason for the log.
	 */
	private static function refused( WP_User $user, array $claims ) {
		if ( $user->ID && is_wp_error( wp_authenticate_spam_check( $user ) ) ) {
			return 'spam';
		}
		/**
		 * Lets other plugins refuse a sign-in with Microsoft.
		 *
		 * For a new account it runs twice: before the account is created, with an
		 * empty user (ID 0), and again with the new user before they are signed in.
		 * For an account linked by e-mail address it runs before the code is sent and
		 * again when the code is confirmed, then only with oid, tid and preferred_username.
		 *
		 * @param true|WP_Error $allow  Return a WP_Error to refuse.
		 * @param WP_User       $user
		 * @param array         $claims Verified ID token claims.
		 */
		$allow = apply_filters( 'lgmw_sso_allow_login', true, $user, $claims );
		return true === $allow ? '' : 'filter';
	}

	/**
	 * Tells the person that their account was linked, so a link they did not make
	 * does not go unnoticed. An administrator account linked by e-mail address is
	 * also reported to the site's administration address.
	 */
	private static function mail_linked( $user_id, $by_email = false ) {
		if ( $by_email && LGMW_SSO_Accounts::is_admin_user( $user_id ) ) {
			self::mail_admin_linked( $user_id );
		}
		$user = get_userdata( $user_id );
		if ( ! $user || ! is_email( $user->user_email ) ) {
			return;
		}
		$switched = switch_to_user_locale( $user_id );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$upn      = LGMW_SSO_Accounts::linked_upn( $user_id );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Your account was linked with Microsoft', 'lgmw-login-bridge-for-microsoft-entra' ), $site );
		$lines   = array(
			/* translators: %s: name of the person */
			sprintf( __( 'Hello %s,', 'lgmw-login-bridge-for-microsoft-entra' ), $user->display_name ),
			/* translators: 1: site name, 2: Microsoft user name */
			sprintf( __( 'your account on %1$s is now linked with the Microsoft account %2$s. From now on you can sign in with the "Sign in with Microsoft" button.', 'lgmw-login-bridge-for-microsoft-entra' ), $site, '' !== $upn ? $upn : '-' ),
		);
		$lines[] = __( 'If you did not do this, please tell the administrator of the site right away.', 'lgmw-login-bridge-for-microsoft-entra' );
		$lines[] = home_url( '/' );
		wp_mail( $user->user_email, $subject, implode( "\n\n", $lines ) );
		if ( $switched ) {
			restore_previous_locale();
		}
	}

	private static function mail_admin_linked( $user_id ) {
		$user = get_userdata( $user_id );
		$to   = (string) get_option( 'admin_email' );
		if ( ! $user || ! is_email( $to ) || 0 === strcasecmp( $to, $user->user_email ) ) {
			return;
		}
		$switched = switch_to_locale( get_locale() );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$upn      = LGMW_SSO_Accounts::linked_upn( $user_id );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Administrator account linked with Microsoft', 'lgmw-login-bridge-for-microsoft-entra' ), $site );
		$body    = implode( "\n\n", array(
			/* translators: 1: WordPress user name, 2: site name, 3: Microsoft user name */
			sprintf( __( 'The account "%1$s" with administrator rights on %2$s was linked with the Microsoft account %3$s, because the e-mail address is the same.', 'lgmw-login-bridge-for-microsoft-entra' ), $user->user_login, $site, '' !== $upn ? $upn : '-' ),
			__( 'If this is not right, remove the link in the profile of this user and change the settings of Microsoft sign-in.', 'lgmw-login-bridge-for-microsoft-entra' ),
			LGMW_SSO_Settings::page_url(),
		) );
		wp_mail( $to, $subject, $body );
		if ( $switched ) {
			restore_previous_locale();
		}
	}

	private static function fail( $code, $detail = '', $user_id = 0 ) {
		self::$error = $code;
		LGMW_SSO_Log::add( in_array( $code, array( 'not_registered', 'no_group', 'no_site_access', 'email_exists', 'email_conflict', 'already_linked', 'code_expired', 'code_limit' ), true ) ? 'denied' : 'error', $user_id, $code . ( '' !== $detail ? ' (' . $detail . ')' : '' ) );
	}

	/** The code or the ID token was not accepted. Counts for the throttle, unless Microsoft is the one with a problem. */
	private static function fail_microsoft( $step, $reason ) {
		$outage = 'unreachable' === $reason || 0 === strpos( $reason, 'http_5' );
		if ( ! $outage ) {
			self::count_failure();
		}
		self::fail( $outage ? 'unreachable' : 'failed', $step . ':' . $reason );
	}

	// ---- throttle --------------------------------------------------------
	// Only failures that cost a request to Microsoft count. A refusal after a valid
	// sign-in (no account, no group ...) does not: colleagues often share one address.

	const FAIL_LIMIT  = 20;
	const FAIL_WINDOW = 900;

	/**
	 * REMOTE_ADDR only. Behind a proxy or CDN that is the proxy's address; the
	 * filter lgmw_sso_client_ip can return the real one where the proxy is trusted.
	 */
	public static function client_ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$ip = (string) apply_filters( 'lgmw_sso_client_ip', $ip );
		return false === filter_var( $ip, FILTER_VALIDATE_IP ) ? '' : $ip;
	}

	/** An IPv6 connection owns a whole /64 network, so that part is what counts. */
	private static function ip_key() {
		$ip  = self::client_ip();
		$bin = '' === $ip ? '' : (string) inet_pton( $ip );
		if ( 16 === strlen( $bin ) ) {
			$ip = str_repeat( "\0", 10 ) . "\xff\xff" === substr( $bin, 0, 12 ) ? inet_ntop( substr( $bin, 12 ) ) : bin2hex( substr( $bin, 0, 8 ) );
		}
		return 'lgmw_sso_f_' . substr( hash_hmac( 'sha256', $ip, wp_salt( 'nonce' ) ), 0, 32 );
	}

	private static function throttled() {
		$v = get_site_transient( self::ip_key() );
		return is_array( $v ) && (int) $v['until'] > time() && (int) $v['n'] >= self::FAIL_LIMIT;
	}

	/** Fixed window: the lock ends 15 minutes after the first failure, further requests do not extend it. */
	private static function count_failure() {
		$k = self::ip_key();
		$v = get_site_transient( $k );
		if ( ! is_array( $v ) || (int) $v['until'] <= time() ) {
			$v = array( 'n' => 0, 'until' => time() + self::FAIL_WINDOW );
		}
		$v['n'] = (int) $v['n'] + 1;
		set_site_transient( $k, $v, max( 1, (int) $v['until'] - time() ) );
	}

	// ---- password lock ---------------------------------------------------

	/**
	 * Linked non-admin accounts sign in with Microsoft only, if the site wants that.
	 * Password and session are shared by the whole network, so there the lock of
	 * one site the person belongs to counts on every site.
	 */
	public static function password_locked( $user_id ) {
		if ( ! $user_id || ! LGMW_SSO_Accounts::is_linked( $user_id ) ) {
			return false;
		}
		if ( self::locked_here( $user_id ) ) {
			return true;
		}
		if ( ! LGMW_SSO_Settings::network_mode() || is_super_admin( $user_id ) ) {
			return false;
		}
		foreach ( array_keys( get_blogs_of_user( $user_id ) ) as $blog ) {
			if ( get_current_blog_id() === (int) $blog ) {
				continue;
			}
			switch_to_blog( $blog );
			try {
				$locked = self::locked_here( $user_id );
			} finally {
				restore_current_blog();
			}
			if ( $locked ) {
				return true;
			}
		}
		return false;
	}

	private static function locked_here( $user_id ) {
		$site = LGMW_SSO_Settings::site();
		return $site['block_password'] && LGMW_SSO_Settings::ready()
			&& ! in_array( (int) $user_id, array_map( 'intval', $site['protected'] ), true )
			&& ! LGMW_SSO_Accounts::is_admin_user( $user_id );
	}

	/** Can there be locked accounts on this login page? */
	private static function lock_in_use() {
		return LGMW_SSO_Settings::network_mode() ? LGMW_SSO_Settings::app_complete() : ( LGMW_SSO_Settings::site()['block_password'] && LGMW_SSO_Settings::ready() );
	}

	/**
	 * Same text on the login page for unknown, wrong and locked, so it does not
	 * tell which names belong to linked accounts. Error codes elsewhere stay.
	 */
	public static function same_answer( $errors ) {
		if ( ! is_wp_error( $errors ) || ! self::lock_in_use() ) {
			return $errors;
		}
		foreach ( array(
			'password_blocked' => array( 'lgmw_sso_password_blocked', 'invalid_username', 'invalid_email', 'incorrect_password' ),
			'reset'            => array( 'no_password_reset', 'invalidcombo', 'confirm' ),
		) as $text => $codes ) {
			$hit = array_intersect( $errors->get_error_codes(), $codes );
			foreach ( $hit as $code ) {
				$errors->remove( $code );
			}
			if ( $hit ) {
				$errors->add( 'lgmw_sso_' . $text, esc_html( self::message( $text ) ), 'reset' === $text ? 'message' : '' );
			}
		}
		return $errors;
	}

	/** "Lost your password?" for a locked account ends like for any other account. */
	public static function same_answer_reset( $errors ) {
		if ( ! is_wp_error( $errors ) || ! in_array( 'no_password_reset', $errors->get_error_codes(), true ) || ! self::lock_in_use() ) {
			return;
		}
		if ( 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) ) {
			return;
		}
		$to = ! empty( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ? sanitize_url( wp_unslash( $_REQUEST['redirect_to'] ) ) : 'wp-login.php?checkemail=confirm'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		wp_safe_redirect( $to );
		exit;
	}

	/**
	 * Runs after the core password check. For a locked account the answer is the
	 * same whether the password was right or wrong, so the login form cannot be
	 * used to test passwords of these accounts.
	 */
	public static function block_password( $user, $username, $password ) {
		if ( '' === (string) $password ) {
			return $user;
		}
		$id = 0;
		if ( $user instanceof WP_User ) {
			$id = $user->ID;
		} elseif ( is_string( $username ) && '' !== $username ) {
			$found = get_user_by( 'login', $username );
			if ( ! $found && is_email( $username ) ) {
				$found = get_user_by( 'email', $username );
			}
			$id = $found ? $found->ID : 0;
		}
		if ( $id && self::password_locked( $id ) ) {
			return new WP_Error( 'lgmw_sso_password_blocked', esc_html( self::message( 'password_blocked' ) ) );
		}
		return $user;
	}

	public static function allow_reset( $allow, $user_id ) {
		return self::password_locked( $user_id ) ? false : $allow;
	}

	public static function allow_app_passwords( $available, $user ) {
		return ( $user instanceof WP_User && self::password_locked( $user->ID ) ) ? false : $available;
	}
}
