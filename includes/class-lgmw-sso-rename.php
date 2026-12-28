<?php
defined( 'ABSPATH' ) || exit;

/**
 * Up to 0.4.0 the plugin was called "LGMW SSO for Microsoft Entra ID" and lived
 * in another folder. Settings and links are the same, so nothing has to be moved.
 * But deleting the former plugin runs its uninstall.php, which removes exactly
 * these settings. They are kept aside while that runs and put back afterwards.
 * WP-CLI deletes the files itself and never fires deleted_plugin, hence shutdown.
 */
class LGMW_SSO_Rename {

	const FORMER = 'lgmw-sso-for-microsoft-entra/lgmw-sso-for-microsoft-entra.php';
	const KEEP   = 'lgmw_sso_keep';

	const NETWORK_OPTIONS = array( 'lgmw_sso_app', 'lgmw_sso_secret' );
	const SITE_OPTIONS    = array( 'lgmw_sso_app', 'lgmw_sso_secret', 'lgmw_sso_site', 'lgmw_sso_log', 'lgmw_sso_uri' );

	public static function init() {
		add_action( 'pre_uninstall_plugin', array( __CLASS__, 'keep' ) );
		add_action( 'deleted_plugin', array( __CLASS__, 'deleted' ) );
		// If the request ended between the two.
		add_action( 'admin_init', array( __CLASS__, 'restore' ) );
	}

	public static function keep( $plugin ) {
		if ( self::FORMER !== $plugin ) {
			return;
		}
		$keep = array( 'network' => array(), 'sites' => array() );
		if ( is_multisite() ) {
			foreach ( self::NETWORK_OPTIONS as $name ) {
				$value = get_site_option( $name, null );
				if ( null !== $value ) {
					$keep['network'][ $name ] = $value;
				}
			}
			foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $blog ) {
				switch_to_blog( $blog );
				try {
					$keep['sites'][ (int) $blog ] = self::site_options();
				} finally {
					restore_current_blog();
				}
			}
		} else {
			$keep['sites'][ get_current_blog_id() ] = self::site_options();
		}
		// Holds the encrypted secret for a moment: never autoloaded.
		if ( is_multisite() ) {
			update_site_option( self::KEEP, $keep );
		} else {
			update_option( self::KEEP, $keep, false );
		}
		add_action( 'shutdown', array( __CLASS__, 'restore' ) );
	}

	private static function site_options() {
		$out = array();
		foreach ( self::SITE_OPTIONS as $name ) {
			$value = get_option( $name, null );
			if ( null !== $value ) {
				$out[ $name ] = $value;
			}
		}
		return $out;
	}

	public static function deleted( $plugin ) {
		if ( self::FORMER === $plugin ) {
			self::restore();
		}
	}

	public static function restore() {
		$keep = get_site_option( self::KEEP );
		if ( ! is_array( $keep ) ) {
			return;
		}
		foreach ( (array) ( $keep['network'] ?? array() ) as $name => $value ) {
			if ( in_array( $name, self::NETWORK_OPTIONS, true ) ) {
				update_site_option( $name, $value );
			}
		}
		foreach ( (array) ( $keep['sites'] ?? array() ) as $blog => $options ) {
			if ( is_multisite() ) {
				if ( ! get_site( (int) $blog ) ) {
					continue;
				}
				switch_to_blog( (int) $blog );
			}
			try {
				foreach ( (array) $options as $name => $value ) {
					if ( in_array( $name, self::SITE_OPTIONS, true ) ) {
						update_option( $name, $value, false );
					}
				}
			} finally {
				if ( is_multisite() ) {
					restore_current_blog();
				}
			}
		}
		delete_site_option( self::KEEP );
	}
}
