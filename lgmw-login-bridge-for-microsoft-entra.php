<?php
/**
 * Plugin Name:       LGMW Login Bridge for Microsoft Entra ID
 * Plugin URI:        https://github.com/Leon-Gotz-Media-Works/lgmw-login-bridge-for-microsoft-entra
 * Description:       Sign in to WordPress with Microsoft Entra ID (OpenID Connect). Links accounts by object ID, optional roles from Entra groups, works on single sites and multisite networks.
 * Version:           0.5.0
 * Requires at least: 6.4
 * Requires PHP:      8.0
 * Author:            Leon Götz Media Works
 * Author URI:        https://lgmw.de/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       lgmw-login-bridge-for-microsoft-entra
 */

defined( 'ABSPATH' ) || exit;

/**
 * Up to 0.4.0 this plugin was called "LGMW SSO for Microsoft Entra ID" and lived in
 * another folder. Both use the same classes and settings, so only one may load.
 * WordPress loads this one first, and the former one has no such check: as long
 * as it is active, this plugin stays idle.
 */
function lgmw_sso_former_plugin_active() {
	$former = 'lgmw-sso-for-microsoft-entra/lgmw-sso-for-microsoft-entra.php';
	if ( defined( 'LGMW_SSO_VERSION' ) || in_array( $former, (array) get_option( 'active_plugins', array() ), true ) ) {
		return true;
	}
	return is_multisite() && isset( ( (array) get_site_option( 'active_sitewide_plugins', array() ) )[ $former ] );
}

function lgmw_sso_former_plugin_notice() {
	$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
	if ( ! $screen || ! in_array( $screen->id, array( 'plugins', 'plugins-network' ), true ) || ! current_user_can( 'activate_plugins' ) ) {
		return;
	}
	echo '<div class="notice notice-warning"><p>' . esc_html__( '"LGMW Login Bridge for Microsoft Entra ID" is the new name of "LGMW SSO for Microsoft Entra ID". It does nothing while the plugin with the former name is active. Deactivate and delete that one; settings and linked accounts stay as they are.', 'lgmw-login-bridge-for-microsoft-entra' ) . '</p></div>';
}

if ( lgmw_sso_former_plugin_active() ) {
	add_action( 'admin_notices', 'lgmw_sso_former_plugin_notice' );
	add_action( 'network_admin_notices', 'lgmw_sso_former_plugin_notice' );
	return;
}

define( 'LGMW_SSO_VERSION', '0.5.0' );
define( 'LGMW_SSO_FILE', __FILE__ );
define( 'LGMW_SSO_DIR', plugin_dir_path( __FILE__ ) );

require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-settings.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-log.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-jwt.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-client.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-accounts.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-login.php';
require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-rename.php';

LGMW_SSO_Accounts::init();
LGMW_SSO_Login::init();
LGMW_SSO_Rename::init(); // also outside wp-admin: WP-CLI can uninstall plugins too

if ( is_admin() ) {
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-admin.php';
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-profile.php';
	require_once LGMW_SSO_DIR . 'includes/class-lgmw-sso-privacy.php';
	LGMW_SSO_Admin::init();
	LGMW_SSO_Profile::init();
	LGMW_SSO_Privacy::init();
}
