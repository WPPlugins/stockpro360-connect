<?php
/**
 * Plugin Name: StockPro 360 Connect for WooCommerce
 * Description: Sincroniza catálogo, taxonomías, inventario, clientes y pedidos entre StockPro 360 y WooCommerce mediante HMAC.
 * Version: 0.5.5
 * Author: StockPro 360
 * Author URI: https://stockpro360.com
 * Requires at least: 6.5
 * Requires PHP: 8.1
 * Requires Plugins: woocommerce
 * WC requires at least: 8.5
 * Text Domain: stockpro360-connect
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

defined('ABSPATH') || exit;

define('SP360_CONNECT_VERSION', '0.5.5');
define('SP360_CONNECT_FILE', __FILE__);
define('SP360_CONNECT_OPTION', 'sp360_connect_settings');

final class SP360_Connect_Crypto {
    private static function key(): string {
        $material = (defined('AUTH_KEY') ? AUTH_KEY : '')
            . (defined('SECURE_AUTH_KEY') ? SECURE_AUTH_KEY : '')
            . (defined('LOGGED_IN_KEY') ? LOGGED_IN_KEY : '');
        if (strlen($material) < 32) {
            throw new RuntimeException('Las claves de seguridad de WordPress no están configuradas.');
        }
        return hash('sha256', $material, true);
    }

    public static function encrypt(string $plain): string {
        if ($plain === '') {
            throw new InvalidArgumentException('No se puede guardar un secreto vacío.');
        }
        $key = self::key();
        if (function_exists('sodium_crypto_secretbox')) {
            $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $cipher = sodium_crypto_secretbox($plain, $nonce, $key);
            return 'sodium:' . base64_encode($nonce . $cipher);
        }
        if (function_exists('openssl_encrypt')) {
            $iv = random_bytes(12);
            $tag = '';
            $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
            if ($cipher === false) {
                throw new RuntimeException('No se pudo cifrar el secreto.');
            }
            return 'aesgcm:' . base64_encode($iv . $tag . $cipher);
        }
        throw new RuntimeException('El servidor necesita Sodium u OpenSSL para guardar secretos.');
    }

    public static function decrypt(string $encoded): string {
        $key = self::key();
        if (str_starts_with($encoded, 'sodium:')) {
            $raw = base64_decode(substr($encoded, 7), true);
            if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
                throw new RuntimeException('Secreto cifrado inválido.');
            }
            $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $plain = sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $nonce, $key);
            if ($plain === false) {
                throw new RuntimeException('No se pudo descifrar el secreto.');
            }
            return $plain;
        }
        if (str_starts_with($encoded, 'aesgcm:')) {
            $raw = base64_decode(substr($encoded, 7), true);
            if ($raw === false || strlen($raw) <= 28) {
                throw new RuntimeException('Secreto cifrado inválido.');
            }
            $plain = openssl_decrypt(
                substr($raw, 28),
                'aes-256-gcm',
                $key,
                OPENSSL_RAW_DATA,
                substr($raw, 0, 12),
                substr($raw, 12, 16)
            );
            if ($plain === false) {
                throw new RuntimeException('No se pudo descifrar el secreto.');
            }
            return $plain;
        }
        throw new RuntimeException('Formato de secreto no reconocido.');
    }
}

final class SP360_Connect_Settings {
    public static function all(): array {
        $settings = get_option(SP360_CONNECT_OPTION, array());
        return is_array($settings) ? $settings : array();
    }

    public static function get(string $key, $default = null) {
        $settings = self::all();
        return array_key_exists($key, $settings) ? $settings[$key] : $default;
    }

    public static function update(array $values): void {
        update_option(SP360_CONNECT_OPTION, array_merge(self::all(), $values), false);
    }

    public static function paired(): bool {
        return (bool) self::get('connection_id')
            && (bool) self::get('woo_to_stockpro_key_id')
            && (bool) self::get('stockpro_to_woo_key_id');
    }

    public static function enabled(): bool {
        return self::paired() && self::get('local_sync_enabled', false) === true;
    }

    public static function secret(string $direction): string {
        $encoded = (string) self::get($direction . '_secret', '');
        return $encoded !== '' ? SP360_Connect_Crypto::decrypt($encoded) : '';
    }

    public static function save_pairing(array $payload, string $api_base_url): void {
        $stockpro_to_woo = isset($payload['stockpro_to_woo']) && is_array($payload['stockpro_to_woo'])
            ? $payload['stockpro_to_woo'] : array();
        $woo_to_stockpro = isset($payload['woo_to_stockpro']) && is_array($payload['woo_to_stockpro'])
            ? $payload['woo_to_stockpro'] : array();
        if (empty($payload['connection_id']) || empty($stockpro_to_woo['key_id'])
            || empty($stockpro_to_woo['secret']) || empty($woo_to_stockpro['key_id'])
            || empty($woo_to_stockpro['secret'])) {
            throw new RuntimeException('StockPro devolvió una configuración incompleta.');
        }
        self::update(array(
            'api_base_url' => untrailingslashit(esc_url_raw($api_base_url)),
            'connection_id' => sanitize_text_field($payload['connection_id']),
            'store_id' => sanitize_text_field($payload['store_id'] ?? ''),
            'warehouse_id' => sanitize_text_field($payload['warehouse_id'] ?? ''),
            'price_source' => sanitize_text_field($payload['price_source'] ?? 'online_regular'),
            'currency_code' => sanitize_text_field($payload['currency_code'] ?? 'USD'),
            'stockpro_to_woo_key_id' => sanitize_text_field($stockpro_to_woo['key_id']),
            'stockpro_to_woo_secret' => SP360_Connect_Crypto::encrypt((string) $stockpro_to_woo['secret']),
            'woo_to_stockpro_key_id' => sanitize_text_field($woo_to_stockpro['key_id']),
            'woo_to_stockpro_secret' => SP360_Connect_Crypto::encrypt((string) $woo_to_stockpro['secret']),
            'local_sync_enabled' => false,
            'paired_at' => gmdate('c'),
            'last_error' => '',
        ));
    }
}

final class SP360_Connect_Client {
    public static function request(string $route, array $payload = array(), float $timeout = 25) {
        if (!SP360_Connect_Settings::paired()) {
            return new WP_Error('sp360_not_paired', 'El plugin todavía no está emparejado.');
        }
        $api = (string) SP360_Connect_Settings::get('api_base_url', '');
        $key_id = (string) SP360_Connect_Settings::get('woo_to_stockpro_key_id', '');
        try {
            $secret = SP360_Connect_Settings::secret('woo_to_stockpro');
        } catch (Throwable $error) {
            return new WP_Error('sp360_secret_error', $error->getMessage());
        }
        $route = '/' . ltrim($route, '/');
        $json_payload = empty($payload) ? (object) array() : $payload;
        $raw = wp_json_encode($json_payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($raw)) {
            return new WP_Error('sp360_json_error', 'No se pudo preparar la solicitud.');
        }
        $timestamp = (string) time();
        $nonce = str_replace('-', '', wp_generate_uuid4());
        $canonical = "POST\n{$route}\n{$timestamp}\n{$nonce}\n" . hash('sha256', $raw);
        $secret_bytes = base64_decode($secret, true);
        if ($secret_bytes === false || strlen($secret_bytes) !== 32) {
            return new WP_Error('sp360_secret_invalid', 'La clave HMAC guardada no es válida.');
        }
        $signature = base64_encode(hash_hmac('sha256', $canonical, $secret_bytes, true));
        $response = wp_remote_post($api . $route, array(
            'timeout' => $timeout,
            'redirection' => 0,
            'headers' => array(
                'Content-Type' => 'application/json',
                'Accept' => 'application/json',
                'X-SP360-Key-Id' => $key_id,
                'X-SP360-Timestamp' => $timestamp,
                'X-SP360-Nonce' => $nonce,
                'X-SP360-Signature' => $signature,
                'User-Agent' => 'StockPro360-Connect/' . SP360_CONNECT_VERSION,
            ),
            'body' => $raw,
        ));
        if (is_wp_error($response)) {
            return $response;
        }
        $status = (int) wp_remote_retrieve_response_code($response);
        $decoded = json_decode((string) wp_remote_retrieve_body($response), true);
        if (!is_array($decoded)) {
            return new WP_Error('sp360_bad_response', 'StockPro devolvió una respuesta no válida.');
        }
        if ($status < 200 || $status >= 300 || empty($decoded['ok'])) {
            return new WP_Error(
                sanitize_key($decoded['error'] ?? 'sp360_request_failed'),
                sanitize_text_field($decoded['error'] ?? ('StockPro respondió HTTP ' . $status))
            );
        }
        return $decoded;
    }
}

/**
 * Supplies a normalized, server-validated currency snapshot to the storefront.
 * The theme may consume it through the filters below, but the provider remains
 * usable by payment plugins when a different WooCommerce theme is active.
 */
final class SP360_Connect_Currency {
    private const CACHE_SECONDS = 300;

    public static function config() {
        if (!SP360_Connect_Settings::paired() || !SP360_Connect_Settings::enabled()) {
            return new WP_Error('sp360_currency_unavailable', 'La conexión de StockPro 360 no está activa.');
        }

        $connection_id = sanitize_key((string) SP360_Connect_Settings::get('connection_id', 'unpaired'));
        $cache_key = 'sp360_storefront_' . substr(hash('sha256', $connection_id), 0, 20);
        $cached = get_transient($cache_key);
        if (is_array($cached) && !empty($cached['rates'])) {
            return $cached;
        }

        $result = SP360_Connect_Client::request('/storefront-config');
        if (is_wp_error($result)) {
            return $result;
        }

        $base_currency = self::currency_code($result['base_currency'] ?? 'USD', 'USD');
        $rates = array(array(
            'currency_code' => $base_currency,
            'rate' => 1.0,
            'name' => $base_currency === 'USD' ? 'Dólar estadounidense' : $base_currency,
            'symbol' => $base_currency === 'USD' ? '$' : $base_currency,
            'rate_type' => 'base',
            'source' => 'base',
            'effective_from' => '',
        ));

        foreach ((array) ($result['rates'] ?? array()) as $item) {
            $code = self::currency_code($item['currency_code'] ?? '');
            $rate = isset($item['rate']) ? (float) $item['rate'] : 0.0;
            if ($code === '' || $code === $base_currency || !is_finite($rate) || $rate <= 0) {
                continue;
            }
            $rates[] = array(
                'currency_code' => $code,
                'rate' => $rate,
                'name' => sanitize_text_field((string) ($item['name'] ?? $code)),
                'symbol' => sanitize_text_field((string) ($item['symbol'] ?? $code)),
                'rate_type' => sanitize_key((string) ($item['rate_type'] ?? '')),
                'source' => sanitize_text_field((string) ($item['source'] ?? 'StockPro 360')),
                'effective_from' => sanitize_text_field((string) ($item['effective_from'] ?? '')),
            );
        }

        $payload = array(
            'ok' => true,
            'provider' => 'stockpro360-connect',
            'base_currency' => $base_currency,
            'local_currency_code' => self::currency_code($result['local_currency_code'] ?? $base_currency, $base_currency),
            'rates' => $rates,
            'display_only' => false,
            'server_quotes' => true,
            'cached_at' => gmdate('c'),
        );
        set_transient($cache_key, $payload, self::CACHE_SECONDS);
        return $payload;
    }

    public static function filter_config($config) {
        $connected = self::config();
        return is_wp_error($connected) ? $config : $connected;
    }

    public static function filter_quote($quote, $original_currency, $original_amount, $settlement_currency) {
        if (is_array($quote) && !empty($quote['settlement_currency'])) {
            return $quote;
        }

        $config = self::config();
        if (is_wp_error($config)) {
            return $quote;
        }

        $original_currency = self::currency_code($original_currency);
        $settlement_currency = self::currency_code($settlement_currency);
        $amount = (float) $original_amount;
        if ($original_currency !== $config['base_currency'] || $settlement_currency === '' || $amount <= 0) {
            return $quote;
        }

        foreach ($config['rates'] as $item) {
            if (($item['currency_code'] ?? '') !== $settlement_currency) {
                continue;
            }
            $rate = (float) ($item['rate'] ?? 0);
            if ($rate <= 0) {
                return $quote;
            }
            $decimals = $settlement_currency === 'JPY' ? 0 : 2;
            return array(
                'original_currency' => $original_currency,
                'original_amount' => number_format($amount, 2, '.', ''),
                'settlement_currency' => $settlement_currency,
                'settlement_amount' => number_format(round($amount * $rate, $decimals, PHP_ROUND_HALF_UP), $decimals, '.', ''),
                'rate' => (string) $rate,
                'source' => sanitize_text_field((string) ($item['source'] ?? 'StockPro 360')),
                'rate_date' => sanitize_text_field((string) ($item['effective_from'] ?? $config['cached_at'])),
                'provider' => 'stockpro360-connect',
            );
        }
        return $quote;
    }

    private static function currency_code($value, string $fallback = ''): string {
        $code = strtoupper(sanitize_key((string) $value));
        return preg_match('/^[A-Z]{3,6}$/', $code) ? $code : $fallback;
    }
}

final class SP360_Connect_REST {
    public static function register(): void {
        register_rest_route('stockpro360/v1', '/health', array(
            'methods' => 'POST',
            'callback' => array(__CLASS__, 'health'),
            'permission_callback' => '__return_true',
        ));
        register_rest_route('stockpro360/v1', '/storefront-config', array(
            'methods' => 'GET',
            'callback' => array(__CLASS__, 'storefront_config'),
            'permission_callback' => '__return_true',
        ));
        register_rest_route('stockpro360/v1', '/catalog-export', array(
            'methods' => 'POST',
            'callback' => array(__CLASS__, 'catalog_export'),
            'permission_callback' => '__return_true',
        ));
        register_rest_route('stockpro360/v1', '/catalog-import-links', array(
            'methods' => 'POST',
            'callback' => array(__CLASS__, 'catalog_import_links'),
            'permission_callback' => '__return_true',
        ));
    }

    public static function storefront_config() {
        $payload = SP360_Connect_Currency::config();
        if (is_wp_error($payload)) {
            return new WP_REST_Response(array(
                'ok' => false,
                'error' => 'STOREFRONT_CONFIG_UNAVAILABLE',
            ), 503);
        }
        $response = new WP_REST_Response($payload, 200);
        $response->header('Cache-Control', 'private, no-store');
        return $response;
    }

    private static function export_statuses(): array {
        return array('publish', 'draft', 'pending', 'private');
    }

    private static function paginated_products(array $extra): object {
        $result = wc_get_products(array_merge(array(
            'status' => self::export_statuses(),
            'return' => 'objects',
            'paginate' => true,
            'orderby' => 'ID',
            'order' => 'ASC',
        ), $extra));
        if (!is_object($result) || !isset($result->products, $result->total, $result->max_num_pages)) {
            throw new RuntimeException('WooCommerce no devolvió un catálogo paginado válido.');
        }
        return $result;
    }

    private static function product_type_summary(int $total, int $simple_total): array {
        $skipped = array();
        $known_skipped = 0;
        foreach (wc_get_product_types() as $type => $label) {
            $type = sanitize_key((string) $type);
            if ($type === '' || $type === 'simple') {
                continue;
            }
            $query = self::paginated_products(array(
                'type' => $type,
                'limit' => 1,
                'page' => 1,
            ));
            $count = max(0, (int) $query->total);
            if ($count > 0) {
                $known_skipped += $count;
                $skipped[] = array(
                    'type' => $type,
                    'label' => wp_strip_all_tags((string) $label),
                    'count' => $count,
                );
            }
        }
        $other = max(0, $total - $simple_total - $known_skipped);
        if ($other > 0) {
            $skipped[] = array(
                'type' => 'other',
                'label' => 'Otros tipos',
                'count' => $other,
            );
        }
        return $skipped;
    }

    private static function export_product(WC_Product $product): array {
        $categories = wp_get_post_terms($product->get_id(), 'product_cat', array('fields' => 'names'));
        $tags = wp_get_post_terms($product->get_id(), 'product_tag', array('fields' => 'names'));
        $image_url = $product->get_image_id() ? wp_get_attachment_url($product->get_image_id()) : '';
        $modified = $product->get_date_modified();
        $barcode = method_exists($product, 'get_global_unique_id')
            ? (string) $product->get_global_unique_id()
            : '';
        $cost = $product->get_meta('_wc_cog_cost', true);
        return array(
            'wc_product_id' => $product->get_id(),
            'product_type' => $product->get_type(),
            'sku' => sanitize_text_field((string) $product->get_sku()),
            'barcode' => sanitize_text_field($barcode),
            'name' => wp_strip_all_tags((string) $product->get_name()),
            'description' => wp_strip_all_tags((string) $product->get_description()),
            'short_description' => wp_strip_all_tags((string) $product->get_short_description()),
            'category' => !is_wp_error($categories) && !empty($categories)
                ? wp_strip_all_tags((string) $categories[0]) : '',
            'categories' => is_wp_error($categories) ? array() : array_values(array_map('wp_strip_all_tags', $categories)),
            'tags' => is_wp_error($tags) ? array() : array_values(array_map('wp_strip_all_tags', $tags)),
            'image_url' => $image_url ? esc_url_raw($image_url) : '',
            'price' => is_numeric($product->get_price()) ? (float) $product->get_price() : 0,
            'regular_price' => is_numeric($product->get_regular_price()) ? (float) $product->get_regular_price() : 0,
            'sale_price' => is_numeric($product->get_sale_price()) ? (float) $product->get_sale_price() : null,
            'cost' => is_numeric($cost) ? (float) $cost : 0,
            'manage_stock' => $product->get_manage_stock(),
            'stock_quantity' => $product->get_manage_stock() && $product->get_stock_quantity() !== null
                ? (float) $product->get_stock_quantity() : null,
            'stock_status' => sanitize_key((string) $product->get_stock_status()),
            'allow_backorder' => $product->backorders_allowed(),
            'status' => sanitize_key((string) $product->get_status()),
            'catalog_visibility' => sanitize_key((string) $product->get_catalog_visibility()),
            'is_featured' => $product->is_featured(),
            'weight_kg' => is_numeric($product->get_weight()) ? (float) $product->get_weight() : null,
            'wc_modified_gmt' => $modified ? gmdate('c', $modified->getTimestamp()) : gmdate('c'),
        );
    }

    public static function catalog_export(WP_REST_Request $request) {
        $verified = self::verify($request, '/catalog-export');
        if (is_wp_error($verified)) {
            return $verified;
        }
        if (!function_exists('wc_get_products')) {
            return new WP_Error('sp360_woocommerce_required', 'WooCommerce no está disponible.', array('status' => 503));
        }
        $body = $request->get_json_params();
        $page = min(max((int) ($body['page'] ?? 1), 1), 100000);
        $limit = min(max((int) ($body['limit'] ?? 50), 1), 100);
        try {
            $simple = self::paginated_products(array(
                'type' => 'simple',
                'limit' => $limit,
                'page' => $page,
            ));
            $items = array();
            foreach ($simple->products as $product) {
                if ($product instanceof WC_Product && $product->is_type('simple')) {
                    $items[] = self::export_product($product);
                }
            }
            $all = self::paginated_products(array('limit' => 1, 'page' => 1));
            $supported_total = max(0, (int) $simple->total);
            $total_products = max(0, (int) $all->total);
            $total_pages = max(1, (int) $simple->max_num_pages);
            $payload = array(
                'ok' => true,
                'items' => $items,
                'page' => $page,
                'per_page' => $limit,
                'total_pages' => $total_pages,
                'total_products' => $total_products,
                'supported_total' => $supported_total,
                'skipped_total' => max(0, $total_products - $supported_total),
                'has_more' => $page < $total_pages,
                'next_page' => $page < $total_pages ? $page + 1 : null,
                'currency' => get_woocommerce_currency(),
            );
            if (!empty($body['include_summary'])) {
                $payload['skipped_by_type'] = self::product_type_summary($total_products, $supported_total);
            }
            $response = new WP_REST_Response($payload, 200);
            $response->header('Cache-Control', 'private, no-store');
            return $response;
        } catch (Throwable $error) {
            return new WP_Error(
                'sp360_catalog_export_failed',
                sanitize_text_field($error->getMessage()),
                array('status' => 500)
            );
        }
    }

    public static function catalog_import_links(WP_REST_Request $request) {
        $verified = self::verify($request, '/catalog-import-links');
        if (is_wp_error($verified)) {
            return $verified;
        }
        $body = $request->get_json_params();
        $items = isset($body['items']) && is_array($body['items']) ? array_slice($body['items'], 0, 100) : array();
        $linked = array();
        $errors = array();
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }
            try {
                $linked[] = SP360_Connect_Catalog::link_existing_product(
                    sanitize_text_field((string) ($item['stockpro_product_id'] ?? '')),
                    (int) ($item['wc_product_id'] ?? 0),
                    sanitize_text_field((string) ($item['version'] ?? ''))
                );
            } catch (Throwable $error) {
                $errors[] = array(
                    'wc_product_id' => (int) ($item['wc_product_id'] ?? 0),
                    'error' => sanitize_text_field($error->getMessage()),
                );
            }
        }
        return new WP_REST_Response(array(
            'ok' => empty($errors),
            'linked' => count($linked),
            'items' => $linked,
            'errors' => $errors,
        ), empty($errors) ? 200 : 409);
    }

    private static function claim_nonce(string $key_id, string $nonce, int $expires_at): bool {
        global $wpdb;
        $table = $wpdb->prefix . 'sp360_nonces';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Remove expired rows from the plugin's nonce table.
        $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE expires_at < %s', $table, gmdate('Y-m-d H:i:s')));
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- The unique key must claim the nonce atomically in the database.
        $inserted = $wpdb->query($wpdb->prepare(
            'INSERT IGNORE INTO %i (key_id, nonce, expires_at, created_at) VALUES (%s, %s, %s, %s)',
            $table,
            $key_id,
            $nonce,
            gmdate('Y-m-d H:i:s', $expires_at),
            gmdate('Y-m-d H:i:s')
        ));
        return $inserted === 1;
    }

    private static function verify(WP_REST_Request $request, string $route) {
        if (!SP360_Connect_Settings::paired()) {
            return new WP_Error('sp360_not_paired', 'Conexión no configurada.', array('status' => 401));
        }
        $key_id = sanitize_text_field((string) $request->get_header('x-sp360-key-id'));
        $timestamp = (string) $request->get_header('x-sp360-timestamp');
        $nonce = sanitize_text_field((string) $request->get_header('x-sp360-nonce'));
        $signature = trim((string) $request->get_header('x-sp360-signature'));
        if ($key_id !== SP360_Connect_Settings::get('stockpro_to_woo_key_id')
            || !preg_match('/^\d{10}$/', $timestamp)
            || abs(time() - (int) $timestamp) > 300
            || !preg_match('/^[A-Za-z0-9_-]{16,100}$/', $nonce)) {
            return new WP_Error('sp360_auth_invalid', 'Autenticación inválida.', array('status' => 401));
        }
        try {
            $secret = SP360_Connect_Settings::secret('stockpro_to_woo');
        } catch (Throwable $error) {
            return new WP_Error('sp360_secret_error', $error->getMessage(), array('status' => 401));
        }
        $secret_bytes = base64_decode($secret, true);
        if ($secret_bytes === false || strlen($secret_bytes) !== 32) {
            return new WP_Error('sp360_secret_invalid', 'Clave HMAC inválida.', array('status' => 401));
        }
        $raw = (string) $request->get_body();
        $canonical = "POST\n{$route}\n{$timestamp}\n{$nonce}\n" . hash('sha256', $raw);
        $expected = base64_encode(hash_hmac('sha256', $canonical, $secret_bytes, true));
        if (!hash_equals($expected, $signature)) {
            return new WP_Error('sp360_signature_invalid', 'Firma inválida.', array('status' => 401));
        }
        if (!self::claim_nonce($key_id, $nonce, time() + 600)) {
            return new WP_Error('sp360_replay', 'Solicitud repetida.', array('status' => 409));
        }
        return true;
    }

    public static function health(WP_REST_Request $request) {
        $verified = self::verify($request, '/health');
        if (is_wp_error($verified)) {
            return $verified;
        }
        $body = $request->get_json_params();
        $challenge = sanitize_text_field($body['challenge'] ?? '');
        $inbound = SP360_Connect_Client::request('/health', array(
            'challenge' => $challenge,
            'site_url' => home_url('/'),
            'checked_at' => gmdate('c'),
        ));
        $inbound_ok = !is_wp_error($inbound) && !empty($inbound['ok']);
        SP360_Connect_Settings::update(array(
            'last_stockpro_health_at' => gmdate('c'),
            'last_inbound_ok' => $inbound_ok,
            'last_error' => is_wp_error($inbound) ? $inbound->get_error_message() : '',
        ));
        return new WP_REST_Response(array(
            'ok' => true,
            'challenge' => $challenge,
            'inbound_ok' => $inbound_ok,
            'plugin_version' => SP360_CONNECT_VERSION,
            'woocommerce_version' => defined('WC_VERSION') ? WC_VERSION : null,
            'wordpress_version' => get_bloginfo('version'),
            'currency' => function_exists('get_woocommerce_currency') ? get_woocommerce_currency() : null,
        ), 200);
    }
}

final class SP360_Connect_Catalog {
    public static function sync_pending(): bool {
        if (!get_transient('sp360_catalog_sync_pending')) {
            return false;
        }
        if (function_exists('as_has_scheduled_action')
            && !as_has_scheduled_action('sp360_catalog_page', null, 'stockpro360-connect')) {
            delete_transient('sp360_catalog_sync_pending');
            return false;
        }
        return true;
    }

    public static function schedule_full_sync(): void {
        if (!SP360_Connect_Settings::enabled() || self::sync_pending()) {
            return;
        }
        set_transient('sp360_catalog_sync_pending', '1', 10 * MINUTE_IN_SECONDS);
        delete_transient('sp360_catalog_sync_error');
        if (function_exists('as_enqueue_async_action')) {
            as_enqueue_async_action('sp360_catalog_page', array(''), 'stockpro360-connect', true);
        }
    }

    public static function run_page(string $cursor = ''): void {
        if (!SP360_Connect_Settings::enabled()) {
            delete_transient('sp360_catalog_sync_pending');
            return;
        }
        $response = SP360_Connect_Client::request('/catalog', array(
            'cursor' => $cursor !== '' ? $cursor : null,
            'limit' => 50,
        ));
        if (is_wp_error($response)) {
            SP360_Connect_Settings::update(array('last_error' => $response->get_error_message()));
            delete_transient('sp360_catalog_sync_pending');
            throw new RuntimeException(esc_html(sanitize_text_field($response->get_error_message())));
        }
        $reports = array();
        foreach (($response['items'] ?? array()) as $item) {
            if (!is_array($item)) {
                continue;
            }
            try {
                $report = self::upsert_product($item);
                if ($report) {
                    $reports[] = $report;
                }
            } catch (Throwable $error) {
                $reports[] = array(
                    'stockpro_product_id' => sanitize_text_field($item['id'] ?? ''),
                    'wc_product_id' => 0,
                    'status' => 'error',
                    'error' => $error->getMessage(),
                    'stockpro_version' => sanitize_text_field($item['version'] ?? ''),
                );
            }
        }
        $successful_reports = array_values(array_filter($reports, static function (array $report): bool {
            return !empty($report['wc_product_id']) && ($report['status'] ?? '') === 'linked';
        }));
        if ($successful_reports) {
            $linked = SP360_Connect_Client::request('/product-links', array('items' => $successful_reports));
            if (is_wp_error($linked)) {
                set_transient('sp360_catalog_sync_error', $linked->get_error_message(), 30 * MINUTE_IN_SECONDS);
            }
        }
        $failed_reports = array_values(array_filter($reports, static function (array $report): bool {
            return ($report['status'] ?? '') === 'error';
        }));
        if ($failed_reports) {
            $first_error = sanitize_text_field((string) ($failed_reports[0]['error'] ?? 'Producto no sincronizado'));
            set_transient(
                'sp360_catalog_sync_error',
                sprintf('%d producto(s) requieren revisión. %s', count($failed_reports), $first_error),
                30 * MINUTE_IN_SECONDS
            );
        }
        $next = sanitize_text_field($response['next_cursor'] ?? '');
        if (!empty($response['has_more']) && $next !== '' && function_exists('as_enqueue_async_action')) {
            as_enqueue_async_action('sp360_catalog_page', array($next), 'stockpro360-connect', true);
            return;
        }
        delete_transient('sp360_catalog_sync_pending');
        $catalog_error = (string) get_transient('sp360_catalog_sync_error');
        SP360_Connect_Settings::update(array(
            'last_catalog_sync_at' => gmdate('c'),
            'last_error' => $catalog_error,
        ));
    }

    private static function linked_product_id(string $stockpro_id): int {
        global $wpdb;
        $table = $wpdb->prefix . 'sp360_product_links';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read the current mapping from the plugin's link table.
        return (int) $wpdb->get_var($wpdb->prepare(
            'SELECT wc_product_id FROM %i WHERE stockpro_product_id = %s',
            $table,
            $stockpro_id
        ));
    }

    private static function save_link(string $stockpro_id, int $wc_product_id, string $version): void {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Update the plugin's uniquely keyed link table.
        $wpdb->replace(
            $wpdb->prefix . 'sp360_product_links',
            array(
                'stockpro_product_id' => $stockpro_id,
                'wc_product_id' => $wc_product_id,
                'stockpro_version' => $version,
                'updated_at' => current_time('mysql', true),
            ),
            array('%s', '%d', '%s', '%s')
        );
    }

    public static function link_existing_product(string $stockpro_id, int $wc_product_id, string $version = ''): array {
        if (!preg_match('/^[0-9a-f-]{36}$/i', $stockpro_id) || $wc_product_id <= 0) {
            throw new InvalidArgumentException('Vínculo de producto inválido.');
        }
        $product = wc_get_product($wc_product_id);
        if (!$product || !$product->is_type('simple')) {
            throw new RuntimeException('El producto de WooCommerce no existe o no es simple.');
        }
        $owner = (string) $product->get_meta('_stockpro360_product_id', true);
        if ($owner !== '' && $owner !== $stockpro_id) {
            throw new RuntimeException('El producto ya está vinculado a otro registro de StockPro.');
        }
        $product->update_meta_data('_stockpro360_product_id', $stockpro_id);
        $product->update_meta_data('_stockpro360_connection_id', SP360_Connect_Settings::get('connection_id'));
        $product->update_meta_data('_stockpro360_version', $version);
        $product->save_meta_data();
        self::save_link($stockpro_id, $wc_product_id, $version);
        return array(
            'stockpro_product_id' => $stockpro_id,
            'wc_product_id' => $wc_product_id,
            'version' => $version,
        );
    }

    private static function term_id($term): int {
        if (is_array($term) && isset($term['term_id'])) {
            return (int) $term['term_id'];
        }
        if (is_numeric($term)) {
            return (int) $term;
        }
        return 0;
    }

    private static function find_term_by_stockpro_id(string $taxonomy, string $meta_key, string $stockpro_id): int {
        if ($stockpro_id === '') {
            return 0;
        }
        $ids = get_terms(array(
            'taxonomy' => $taxonomy,
            'hide_empty' => false,
            'fields' => 'ids',
            'number' => 1,
            'meta_query' => array(array(
                'key' => $meta_key,
                'value' => $stockpro_id,
            )),
        ));
        return is_wp_error($ids) || !$ids ? 0 : (int) $ids[0];
    }

    private static function ensure_term(
        string $taxonomy,
        string $stockpro_id,
        string $meta_key,
        string $name,
        int $parent_id = 0,
        string $slug = '',
        string $description = ''
    ): int {
        $name = sanitize_text_field($name);
        if ($name === '') {
            return 0;
        }
        $slug = sanitize_title($slug !== '' ? $slug : $name);
        $term_id = self::find_term_by_stockpro_id($taxonomy, $meta_key, $stockpro_id);
        if (!$term_id && $slug !== '') {
            $existing = get_term_by('slug', $slug, $taxonomy);
            if ($existing instanceof WP_Term) {
                $term_id = (int) $existing->term_id;
            }
        }
        if (!$term_id) {
            $term_id = self::term_id(term_exists($name, $taxonomy, $parent_id));
        }
        $args = array(
            'description' => wp_kses_post($description),
            'parent' => $parent_id,
            'slug' => $slug,
        );
        if ($term_id) {
            $updated = wp_update_term($term_id, $taxonomy, array_merge($args, array('name' => $name)));
            if (is_wp_error($updated) && $updated->get_error_code() !== 'term_exists') {
                throw new RuntimeException(esc_html(sanitize_text_field($updated->get_error_message())));
            }
        } else {
            $created = wp_insert_term($name, $taxonomy, $args);
            if (is_wp_error($created)) {
                $term_id = (int) $created->get_error_data('term_exists');
                if (!$term_id) {
                    throw new RuntimeException(esc_html(sanitize_text_field($created->get_error_message())));
                }
            } else {
                $term_id = self::term_id($created);
            }
        }
        if ($term_id && $stockpro_id !== '') {
            update_term_meta($term_id, $meta_key, $stockpro_id);
        }
        return $term_id;
    }

    private static function ensure_storefront_root(): int {
        $existing = get_term_by('slug', 'tienda', 'product_cat');
        if ($existing instanceof WP_Term) {
            return (int) $existing->term_id;
        }
        $created = wp_insert_term('Tienda', 'product_cat', array('slug' => 'tienda'));
        if (is_wp_error($created)) {
            $term_id = (int) $created->get_error_data('term_exists');
            if ($term_id) {
                return $term_id;
            }
            throw new RuntimeException(esc_html(sanitize_text_field($created->get_error_message())));
        }
        return self::term_id($created);
    }

    private static function sync_term_image(int $term_id, string $url): void {
        $url = esc_url_raw($url);
        if ($term_id <= 0 || $url === '') {
            return;
        }
        update_term_meta($term_id, '_stockpro360_remote_image_url', $url);
    }

    public static function sync_term_image_job(int $term_id, string $url): void {
        self::sync_term_image($term_id, $url);
    }

    private static function sync_categories(WC_Product $product, array $item): void {
        $root_id = self::ensure_storefront_root();
        $category_ids = array($root_id);
        $parent_id = $root_id;
        $path = isset($item['category_path']) && is_array($item['category_path'])
            ? $item['category_path'] : array();
        if (!$path && !empty($item['category'])) {
            $path[] = array(
                'id' => $item['category_id'] ?? '',
                'name' => $item['category'],
            );
        }
        foreach ($path as $category) {
            if (!is_array($category)) {
                continue;
            }
            $name = sanitize_text_field($category['name'] ?? '');
            $slug = sanitize_title($category['slug'] ?? $name);
            if ($name === '') {
                continue;
            }
            if ($slug === 'tienda' || strtolower($name) === 'tienda') {
                $term_id = $root_id;
                $stockpro_category_id = sanitize_text_field($category['id'] ?? '');
                if ($stockpro_category_id !== '') {
                    update_term_meta($term_id, '_stockpro360_category_id', $stockpro_category_id);
                }
            } else {
                $term_id = self::ensure_term(
                    'product_cat',
                    sanitize_text_field($category['id'] ?? ''),
                    '_stockpro360_category_id',
                    $name,
                    $parent_id,
                    $slug,
                    (string) ($category['description'] ?? '')
                );
            }
            if ($term_id) {
                $category_ids[] = $term_id;
                $parent_id = $term_id;
                self::sync_term_image($term_id, (string) ($category['image_url'] ?? ''));
            }
        }
        $product->set_category_ids(array_values(array_unique(array_map('intval', $category_ids))));
    }

    private static function sync_attributes(WC_Product $product, array $item): void {
        $attributes = array_values(array_filter(
            $product->get_attributes(),
            static function ($attribute): bool {
                if (!($attribute instanceof WC_Product_Attribute)) {
                    return false;
                }
                return !in_array(strtolower($attribute->get_name()), array('modelo', 'unidad'), true);
            }
        ));
        $values = array(
            'Modelo' => sanitize_text_field($item['model'] ?? ''),
            'Unidad' => sanitize_text_field($item['unit_measure'] ?? ''),
        );
        foreach ($values as $name => $value) {
            if ($value === '') {
                continue;
            }
            $attribute = new WC_Product_Attribute();
            $attribute->set_id(0);
            $attribute->set_name($name);
            $attribute->set_options(array($value));
            $attribute->set_position(count($attributes));
            $attribute->set_visible(true);
            $attribute->set_variation(false);
            $attributes[] = $attribute;
        }
        $product->set_attributes($attributes);
    }

    private static function markdown_inline_html(string $text): string {
        $escaped = esc_html($text);
        $formatted = preg_replace('/\*\*([^*]+)\*\*/u', '<strong>$1</strong>', $escaped);
        return is_string($formatted) ? $formatted : $escaped;
    }

    private static function markdown_lite_html(string $text): string {
        $text = trim(str_replace(array("\r\n", "\r"), "\n", $text));
        if ($text === '') {
            return '';
        }
        $blocks = array();
        $bullets = array();
        $flush_bullets = static function () use (&$blocks, &$bullets): void {
            if (!$bullets) {
                return;
            }
            $items = array_map(static function (string $bullet): string {
                return '<li>' . self::markdown_inline_html($bullet) . '</li>';
            }, $bullets);
            $blocks[] = '<ul>' . implode('', $items) . '</ul>';
            $bullets = array();
        };

        foreach (explode("\n", $text) as $raw_line) {
            $line = trim($raw_line);
            if (preg_match('/^[*\-•]\s+(.*)$/u', $line, $match)) {
                $bullets[] = $match[1];
                continue;
            }
            $flush_bullets();
            if ($line !== '') {
                $blocks[] = '<p>' . self::markdown_inline_html($line) . '</p>';
            }
        }
        $flush_bullets();
        return wp_kses_post(implode("\n", $blocks));
    }

    private static function markdown_lite_summary(string $text): string {
        $text = trim(str_replace(array("\r\n", "\r"), "\n", $text));
        if ($text === '') {
            return '';
        }
        $summary_lines = array();
        $first_content_line = '';
        foreach (explode("\n", $text) as $raw_line) {
            $line = trim($raw_line);
            if ($line === '') {
                if ($summary_lines) {
                    break;
                }
                continue;
            }
            if ($first_content_line === '') {
                $first_content_line = $line;
            }
            if (preg_match('/^(?:[*\-•◆♦🔹🔸▪▫])\s+/u', $line)) {
                if ($summary_lines) {
                    break;
                }
                continue;
            }
            $summary_lines[] = $line;
        }
        return $summary_lines ? implode(' ', $summary_lines) : $first_content_line;
    }

    private static function sync_brand_and_tags(int $product_id, array $item): void {
        if (taxonomy_exists('product_brand')) {
            $brand_name = sanitize_text_field($item['brand'] ?? '');
            $brand_ids = array();
            if ($brand_name !== '') {
                $brand_id = self::ensure_term(
                    'product_brand',
                    sanitize_text_field($item['brand_id'] ?? ''),
                    '_stockpro360_brand_id',
                    $brand_name,
                    0,
                    sanitize_title($brand_name),
                    (string) ($item['brand_description'] ?? '')
                );
                if ($brand_id) {
                    $brand_ids[] = $brand_id;
                    self::sync_term_image($brand_id, (string) ($item['brand_logo_url'] ?? ''));
                }
            }
            wp_set_object_terms($product_id, $brand_ids, 'product_brand', false);
        }

        $tags = array();
        foreach ((isset($item['tags']) && is_array($item['tags'])) ? $item['tags'] : array() as $tag) {
            $tag = sanitize_text_field(is_scalar($tag) ? (string) $tag : '');
            if ($tag !== '') {
                $tags[] = $tag;
            }
        }
        $model = sanitize_text_field($item['model'] ?? '');
        if ($model !== '') {
            $tags[] = $model;
        }
        wp_set_object_terms($product_id, array_values(array_unique($tags)), 'product_tag', false);
    }

    private static function upsert_product(array $item): ?array {
        $stockpro_id = sanitize_text_field($item['id'] ?? '');
        if (!preg_match('/^[0-9a-f-]{36}$/i', $stockpro_id)) {
            throw new RuntimeException('ID de producto StockPro inválido.');
        }
        $product_id = self::linked_product_id($stockpro_id);
        if (!$product_id) {
            $found = get_posts(array(
                'post_type' => 'product',
                'post_status' => array('publish', 'draft', 'private'),
                'meta_key' => '_stockpro360_product_id',
                'meta_value' => $stockpro_id,
                'fields' => 'ids',
                'posts_per_page' => 1,
            ));
            $product_id = $found ? (int) $found[0] : 0;
        }
        $sku = sanitize_text_field($item['sku'] ?? '');
        if (!$product_id && $sku !== '') {
            $product_id = (int) wc_get_product_id_by_sku($sku);
            if ($product_id) {
                $owner = (string) get_post_meta($product_id, '_stockpro360_product_id', true);
                if ($owner !== '' && $owner !== $stockpro_id) {
                    throw new RuntimeException('El SKU ya pertenece a otro producto vinculado.');
                }
            }
        }
        $visible = !empty($item['is_visible']);
        if (!$visible && !$product_id) {
            return null;
        }
        $product = $product_id ? wc_get_product($product_id) : new WC_Product_Simple();
        if (!$product || !($product instanceof WC_Product)) {
            throw new RuntimeException('No se pudo abrir el producto de WooCommerce.');
        }
        if (!$product->is_type('simple')) {
            throw new RuntimeException('La primera versión admite productos simples; la variación requiere mapeo explícito.');
        }

        $product->set_name(wp_strip_all_tags((string) ($item['name'] ?? 'Producto')));
        if ($sku !== '' && $product->get_sku() !== $sku) {
            $product->set_sku($sku);
        }
        $description_source = (string) ($item['description'] ?? '');
        $short_description_source = trim((string) ($item['short_description'] ?? ''));
        if ($short_description_source === '') {
            $short_description_source = self::markdown_lite_summary($description_source);
        }
        $product->set_description(self::markdown_lite_html($description_source));
        $product->set_short_description(self::markdown_lite_html($short_description_source));
        $product->set_status($visible ? 'publish' : 'draft');
        $product->set_catalog_visibility($visible ? 'visible' : 'hidden');
        $price = wc_format_decimal($item['price'] ?? 0, wc_get_price_decimals());
        $compare = wc_format_decimal($item['compare_at_price'] ?? 0, wc_get_price_decimals());
        if ((float) $compare > (float) $price) {
            $product->set_regular_price($compare);
            $product->set_sale_price($price);
        } else {
            $product->set_regular_price($price);
            $product->set_sale_price('');
        }
        $manage_stock = !empty($item['manage_stock']);
        $product->set_manage_stock($manage_stock);
        if ($manage_stock) {
            $quantity = (float) ($item['stock_quantity'] ?? 0);
            if (abs($quantity - round($quantity)) > 0.0001) {
                throw new RuntimeException('Stock fraccionario: WooCommerce necesita una extensión de medidas compatible.');
            }
            $product->set_stock_quantity((int) round($quantity));
            $product->set_stock_status($quantity > 0 ? 'instock' : 'outofstock');
            $product->set_backorders(!empty($item['allow_backorder']) ? 'yes' : 'no');
        }
        $product->set_featured(!empty($item['is_featured']));
        $product->update_meta_data('_stockpro360_product_id', $stockpro_id);
        $product->update_meta_data('_stockpro360_connection_id', SP360_Connect_Settings::get('connection_id'));
        $product->update_meta_data('_stockpro360_version', sanitize_text_field($item['version'] ?? ''));
        $product->update_meta_data('_stockpro360_category_id', sanitize_text_field($item['category_id'] ?? ''));
        $product->update_meta_data('_stockpro360_brand_id', sanitize_text_field($item['brand_id'] ?? ''));
        $product->update_meta_data('_stockpro360_model_id', sanitize_text_field($item['model_id'] ?? ''));
        $tiers = isset($item['price_tiers']) && is_array($item['price_tiers'])
            ? $item['price_tiers'] : array();
        foreach (array('regular', 'wholesale', 'vip') as $tier_name) {
            $tier_price = isset($tiers[$tier_name]) && is_numeric($tiers[$tier_name])
                ? wc_format_decimal($tiers[$tier_name], wc_get_price_decimals()) : '';
            $product->update_meta_data('_sp360_price_' . $tier_name, $tier_price);
        }
        self::sync_categories($product, $item);
        self::sync_attributes($product, $item);
        $wc_product_id = $product->save();
        self::sync_brand_and_tags($wc_product_id, $item);
        self::sync_image($wc_product_id, $item);
        self::save_link($stockpro_id, $wc_product_id, sanitize_text_field($item['version'] ?? ''));
        return array(
            'stockpro_product_id' => $stockpro_id,
            'wc_product_id' => $wc_product_id,
            'wc_variation_id' => 0,
            'product_type' => 'simple',
            'stockpro_version' => sanitize_text_field($item['version'] ?? ''),
            'wc_modified_gmt' => gmdate('c'),
            'status' => 'linked',
        );
    }

    private static function sync_image(int $product_id, array $item): void {
        $images = isset($item['images']) && is_array($item['images']) ? $item['images'] : array();
        $sources = array();
        foreach ($images as $image) {
            $source = is_array($image) ? ($image['url'] ?? $image['src'] ?? '') : $image;
            $url = is_string($source) ? esc_url_raw($source, array('https', 'http')) : '';
            if ($url !== '') {
                $sources[$url] = $url;
            }
        }
        $sources = array_values($sources);
        if (!$sources) {
            return;
        }
        if (count($sources) > 1 || ($item['images_complete'] ?? false) === true) {
            self::sync_product_gallery($product_id, $sources);
            return;
        }

        $url = $sources[0];
        if (get_post_meta($product_id, '_stockpro360_image_source', true) === $url
            && wp_attachment_is_image(get_post_thumbnail_id($product_id))) {
            return;
        }
        $attachment_id = self::download_product_image($product_id, $url);
        if (!is_wp_error($attachment_id)) {
            set_post_thumbnail($product_id, (int) $attachment_id);
            update_post_meta($product_id, '_stockpro360_image_source', $url);
        }
    }

    private static function download_product_image(int $product_id, string $url) {
        require_once ABSPATH . 'wp-admin/includes/media.php';
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/image.php';
        return media_sideload_image($url, $product_id, null, 'id');
    }

    private static function sync_product_gallery(int $product_id, array $sources): void {
        $product = wc_get_product($product_id);
        if (!$product) {
            return;
        }

        $meta_key = '_stockpro360_product_image_ids';
        $previous = get_post_meta($product_id, $meta_key, true);
        $previous = is_array($previous) ? $previous : array();
        $available = $previous;
        $gallery = array_map('intval', $product->get_gallery_image_ids());
        foreach (array_merge(array((int) $product->get_image_id()), $gallery) as $attachment_id) {
            if (!$attachment_id) {
                continue;
            }
            $source = (string) get_post_meta($attachment_id, '_source_url', true);
            if (in_array($source, $sources, true)) {
                $available[$source] = $attachment_id;
            }
        }

        $downloaded = $previous;
        $next = array();
        foreach ($sources as $source) {
            $attachment_id = (int) ($available[$source] ?? 0);
            if (!$attachment_id || !wp_attachment_is_image($attachment_id)) {
                $attachment = self::download_product_image($product_id, $source);
                if (is_wp_error($attachment) || !$attachment) {
                    // Keep the published gallery intact while waiting for a retry.
                    if ($downloaded !== $previous) {
                        update_post_meta($product_id, $meta_key, $downloaded);
                    }
                    return;
                }
                $attachment_id = (int) $attachment;
                $downloaded[$source] = $attachment_id;
            }
            $next[$source] = $attachment_id;
        }

        $image_ids = array_values($next);
        $cover_id = $image_ids[0];
        $manual_images = array_diff($gallery, array_map('intval', $previous), $image_ids);
        $next_gallery = array_values(array_unique(array_merge(array_slice($image_ids, 1), $manual_images)));
        $known_ids = array_replace($previous, $next);
        if ($known_ids !== $previous) {
            update_post_meta($product_id, $meta_key, $known_ids);
        }
        if ((int) $product->get_image_id() !== $cover_id || $gallery !== $next_gallery) {
            $product->set_image_id($cover_id);
            $product->set_gallery_image_ids($next_gallery);
            $product->save();
        }
        if ($next !== $known_ids) {
            update_post_meta($product_id, $meta_key, $next);
        }
        if (get_post_meta($product_id, '_stockpro360_image_source', true) !== $sources[0]) {
            update_post_meta($product_id, '_stockpro360_image_source', $sources[0]);
        }
    }
}

final class SP360_Connect_Orders {
    private static bool $applying_remote = false;
    private static array $cancelled_orders = array();

    public static function queue($order_id): void {
        if (self::$applying_remote || !SP360_Connect_Settings::enabled()) {
            return;
        }
        $order_id = (int) $order_id;
        if ($order_id <= 0 || !function_exists('as_enqueue_async_action')) {
            return;
        }
        $order = wc_get_order($order_id);
        if (!$order) {
            return;
        }
        $payload = self::outbound_payload($order);
        if (!$payload || $order->get_meta('_stockpro360_last_event_id', true) === $payload['event_id']) {
            return;
        }
        as_enqueue_async_action(
            'sp360_send_order_event',
            array($order_id, $payload['event_id'], 0),
            'stockpro360-connect',
            true
        );
    }

    public static function queue_status($order_id, string $previous, string $status): void {
        if (self::$applying_remote || !SP360_Connect_Settings::enabled()) {
            return;
        }
        self::queue($order_id);
        if ($status === 'cancelled') {
            self::$cancelled_orders[(int) $order_id] = true;
        }
    }

    public static function queue_blocks_order(WC_Order $order): void {
        self::queue($order->get_id());
    }

    public static function flush_cancellations(): void {
        $order_ids = array_keys(self::$cancelled_orders);
        self::$cancelled_orders = array();
        if (!$order_ids || !SP360_Connect_Settings::enabled()) {
            return;
        }
        // Give cancellations a first attempt even when the scheduler's loopback is delayed.
        // The pending Action Scheduler job remains available for any failure.
        $deadline = microtime(true) + 5.0;
        foreach ($order_ids as $order_id) {
            $order = wc_get_order($order_id);
            $remaining = $deadline - microtime(true);
            if ($remaining <= 0) {
                break;
            }
            if (!$order || !$order->has_status('cancelled')) {
                continue;
            }
            try {
                $result = self::deliver_order($order, $remaining);
                if (is_wp_error($result)) {
                    SP360_Connect_Settings::update(array('last_error' => $result->get_error_message()));
                }
            } catch (Throwable $error) {
                SP360_Connect_Settings::update(array('last_error' => 'Cancelación pendiente de sincronizar.'));
            }
        }
    }

    public static function queue_refund($refund_id): void {
        $refund = wc_get_order((int) $refund_id);
        if ($refund && $refund->get_parent_id()) {
            self::queue($refund->get_parent_id());
        }
    }

    public static function send(int $order_id, string $event_id, int $attempt = 0): void {
        $order = wc_get_order($order_id);
        if (!$order || !SP360_Connect_Settings::enabled()) {
            return;
        }
        $result = self::deliver_order($order);
        if (is_wp_error($result)) {
            SP360_Connect_Settings::update(array('last_error' => $result->get_error_message()));
            if ($attempt < 11 && function_exists('as_schedule_single_action')) {
                $delay = min(3600, 30 * (2 ** min($attempt, 7)));
                as_schedule_single_action(
                    time() + $delay,
                    'sp360_send_order_event',
                    array($order_id, $event_id, $attempt + 1),
                    'stockpro360-connect',
                    true
                );
            }
            throw new RuntimeException(esc_html(sanitize_text_field($result->get_error_message())));
        }
    }

    private static function outbound_payload(WC_Order $order): ?array {
        $snapshot = self::serialize($order);
        $encoded = wp_json_encode($snapshot, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($encoded)) {
            return null;
        }
        return array(
            'event_id' => 'order:' . $order->get_id() . ':v2:' . substr(hash('sha256', $encoded), 0, 32),
            'topic' => 'order.updated',
            'order' => $snapshot,
        );
    }

    private static function deliver_order(WC_Order $order, float $timeout = 25) {
        // Recompute the ID from the snapshot that is actually sent. A queued job
        // can run after a later status change and must never reuse a stale hash.
        $payload = self::outbound_payload($order);
        if (!$payload) {
            return new WP_Error('sp360_order_serialization_failed', 'No se pudo preparar el pedido.');
        }
        $event_id = $payload['event_id'];
        if ($order->get_meta('_stockpro360_last_event_id', true) === $event_id) {
            return true;
        }
        $result = SP360_Connect_Client::request('/orders', $payload, $timeout);
        if (is_wp_error($result)) {
            return $result;
        }
        if (!empty($result['held'])) {
            return new WP_Error('sp360_order_held', 'StockPro tiene pausada la sincronización.');
        }
        // Use the WooCommerce CRUD layer so this remains compatible with HPOS.
        $order->update_meta_data('_stockpro360_last_event_id', $event_id);
        $order->update_meta_data('_stockpro360_last_sync_at', gmdate('c'));
        $order->save_meta_data();
        SP360_Connect_Settings::update(array('last_order_sync_at' => gmdate('c'), 'last_error' => ''));
        return true;
    }

    private static function utc_date($date): ?string {
        if (!$date) {
            return null;
        }
        $copy = clone $date;
        $copy->setTimezone(new DateTimeZone('UTC'));
        return $copy->format(DATE_ATOM);
    }

    private static function address(WC_Order $order, string $kind): array {
        $prefix = $kind === 'shipping' ? 'get_shipping_' : 'get_billing_';
        $value = static function (string $field) use ($order, $prefix): string {
            $method = $prefix . $field;
            return method_exists($order, $method) ? (string) $order->{$method}() : '';
        };
        return array(
            'first_name' => $value('first_name'), 'last_name' => $value('last_name'),
            'company' => $value('company'), 'address_1' => $value('address_1'),
            'address_2' => $value('address_2'), 'city' => $value('city'),
            'state' => $value('state'), 'postcode' => $value('postcode'),
            'country' => $value('country'), 'email' => $value('email'), 'phone' => $value('phone'),
        );
    }

    private static function serialize(WC_Order $order): array {
        $lines = array();
        $subtotal = 0.0;
        foreach ($order->get_items('line_item') as $item_id => $item) {
            $product = $item->get_product();
            $line_subtotal = (float) $item->get_subtotal();
            $subtotal += $line_subtotal;
            $variation = array();
            foreach ($item->get_formatted_meta_data('_', true) as $meta) {
                $variation[sanitize_text_field((string) $meta->display_key)] = wp_strip_all_tags((string) $meta->display_value);
            }
            $lines[] = array(
                'id' => (int) $item_id,
                'product_id' => (int) $item->get_product_id(),
                'variation_id' => (int) $item->get_variation_id(),
                'stockpro_product_id' => $product ? (string) $product->get_meta('_stockpro360_product_id', true) : '',
                'sku' => $product ? (string) $product->get_sku() : '',
                'name' => (string) $item->get_name(),
                'quantity' => (float) $item->get_quantity(),
                'subtotal' => wc_format_decimal($line_subtotal, 4),
                'total' => wc_format_decimal($item->get_total(), 4),
                'variation' => $variation,
            );
        }
        $refunds = array();
        foreach ($order->get_refunds() as $refund) {
            $refund_lines = array();
            foreach ($refund->get_items('line_item') as $refund_item) {
                $refund_lines[] = array(
                    'line_item_id' => (int) $refund_item->get_meta('_refunded_item_id', true),
                    'quantity' => abs((float) $refund_item->get_quantity()),
                    'total' => abs((float) $refund_item->get_total()),
                );
            }
            $refunds[] = array(
                'id' => (int) $refund->get_id(),
                'amount' => abs((float) $refund->get_amount()),
                'reason' => (string) $refund->get_reason(),
                'date_created_gmt' => self::utc_date($refund->get_date_created()),
                'line_items' => $refund_lines,
            );
        }
        return array(
            'id' => (int) $order->get_id(),
            'number' => (string) $order->get_order_number(),
            'customer_id' => (int) $order->get_customer_id(),
            'status' => (string) $order->get_status(),
            'currency' => (string) $order->get_currency(),
            'date_created_gmt' => self::utc_date($order->get_date_created()),
            'date_modified_gmt' => self::utc_date($order->get_date_modified()),
            'date_paid_gmt' => self::utc_date($order->get_date_paid()),
            'is_paid' => $order->is_paid(),
            'subtotal' => wc_format_decimal($subtotal, 4),
            'discount_total' => wc_format_decimal($order->get_discount_total(), 4),
            'shipping_total' => wc_format_decimal($order->get_shipping_total(), 4),
            'tax_total' => wc_format_decimal($order->get_total_tax(), 4),
            'total' => wc_format_decimal($order->get_total(), 4),
            'payment_method' => (string) $order->get_payment_method(),
            'payment_method_title' => (string) $order->get_payment_method_title(),
            'transaction_id' => (string) $order->get_transaction_id(),
            'customer_note' => (string) $order->get_customer_note(),
            'billing' => self::address($order, 'billing'),
            'shipping' => self::address($order, 'shipping'),
            'tracking_number' => (string) $order->get_meta('_stockpro360_tracking_number', true),
            'courier' => (string) $order->get_meta('_stockpro360_courier', true),
            'currency_quote' => array(
                'original_currency' => (string) $order->get_meta('_sp360_fx_original_currency', true),
                'original_amount' => (string) $order->get_meta('_sp360_fx_original_amount', true),
                'settlement_currency' => (string) $order->get_meta('_sp360_fx_settlement_currency', true),
                'settlement_amount' => (string) $order->get_meta('_sp360_fx_settlement_amount', true),
                'rate' => (string) $order->get_meta('_sp360_fx_rate', true),
                'source' => (string) $order->get_meta('_sp360_fx_rate_source', true),
                'rate_date' => (string) $order->get_meta('_sp360_fx_rate_date', true),
                'provider' => (string) $order->get_meta('_sp360_fx_provider', true),
            ),
            'line_items' => $lines,
            'refunds' => $refunds,
        );
    }

    public static function pull_outbox(): void {
        if (!SP360_Connect_Settings::enabled()) {
            return;
        }
        $response = SP360_Connect_Client::request('/outbox/pull', array('limit' => 50));
        if (is_wp_error($response)) {
            SP360_Connect_Settings::update(array('last_error' => $response->get_error_message()));
            return;
        }
        $results = array();
        foreach (($response['events'] ?? array()) as $event) {
            try {
                self::apply_event($event);
                $results[] = array('id' => $event['id'], 'success' => true);
            } catch (Throwable $error) {
                $results[] = array('id' => $event['id'], 'success' => false, 'error' => $error->getMessage());
            }
        }
        if ($results) {
            SP360_Connect_Client::request('/outbox/ack', array('results' => $results));
        }
    }

    public static function reconcile_recent(): void {
        if (!SP360_Connect_Settings::enabled()) {
            return;
        }
        $previous = (string) SP360_Connect_Settings::get('last_order_reconcile_at', '');
        $after = $previous !== '' ? strtotime($previous) : (time() - DAY_IN_SECONDS);
        if (!$after) {
            $after = time() - DAY_IN_SECONDS;
        }
        // Re-read a small overlap so an order modified while the job runs is
        // not missed. Re-import is safe because StockPro locks external IDs.
        $started_at = time();
        $page = 1;
        do {
            $result = wc_get_orders(array(
                'limit' => 100,
                'page' => $page,
                'paginate' => true,
                'return' => 'ids',
                'orderby' => 'modified',
                'order' => 'ASC',
                'date_modified' => '>' . max(0, $after - 120),
                'status' => array_keys(wc_get_order_statuses()),
            ));
            $ids = is_object($result) && isset($result->orders) ? $result->orders : array();
            foreach ($ids as $order_id) {
                self::queue((int) $order_id);
            }
            $max_pages = is_object($result) && isset($result->max_num_pages)
                ? (int) $result->max_num_pages : 0;
            $page++;
        } while ($ids && $page <= $max_pages);
        // The two-minute overlap plus deterministic event IDs makes changes
        // occurring during pagination safe to read again on the next pass.
        SP360_Connect_Settings::update(array('last_order_reconcile_at' => gmdate('c', $started_at)));
    }

    public static function render_fulfillment(WC_Order $order): void {
        $status = $order->get_meta('_stockpro360_fulfillment_status', true);
        if ($status === 'shipped' && $order->has_status('processing')) {
            $label = __('Enviado', 'stockpro360-connect');
        } elseif ($status === 'delivered' && $order->has_status('completed')) {
            $label = __('Entregado', 'stockpro360-connect');
        } else {
            return;
        }
        $courier = (string) $order->get_meta('_stockpro360_courier', true);
        $tracking = (string) $order->get_meta('_stockpro360_tracking_number', true);
        echo '<p class="form-field form-field-wide sp360-order-fulfillment"><strong>'
            . esc_html__('Envío', 'stockpro360-connect') . ' · ' . esc_html($label) . '</strong>';
        if ($courier !== '') {
            echo '<br>' . esc_html($courier);
        }
        if ($tracking !== '') {
            echo '<br>' . esc_html__('Seguimiento', 'stockpro360-connect') . ' · ' . esc_html($tracking);
        }
        echo '</p>';
    }

    private static function event_time($value): ?DateTimeImmutable {
        if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/', $value)) {
            return null;
        }
        try {
            return new DateTimeImmutable($value);
        } catch (Exception $error) {
            return null;
        }
    }

    private static function apply_event(array $event): void {
        $topic = (string) ($event['topic'] ?? '');
        $payload = isset($event['payload']) && is_array($event['payload']) ? $event['payload'] : array();
        if ($topic === 'catalog.product_changed') {
            SP360_Connect_Catalog::schedule_full_sync();
            return;
        }
        if ($topic !== 'order.updated') {
            return;
        }
        $order = wc_get_order((int) ($payload['wc_order_id'] ?? 0));
        if (!$order) {
            throw new RuntimeException('No existe el pedido WooCommerce vinculado.');
        }
        $map = array(
            'pending' => 'pending', 'confirmed' => 'processing', 'preparing' => 'processing',
            'ready' => 'processing', 'shipped' => 'processing', 'delivered' => 'completed',
            'cancelled' => 'cancelled', 'refunded' => 'refunded',
        );
        $status = (string) ($payload['stockpro_status'] ?? '');
        $target = $map[$status] ?? '';
        $event_id = sanitize_text_field($event['id'] ?? '');
        $incoming_time = self::event_time($payload['updated_at'] ?? null);
        $last_time = self::event_time($order->get_meta('_stockpro360_last_inbound_at', true));
        if ($target === '' || ($event_id !== '' && $event_id === $order->get_meta('_stockpro360_last_inbound_event', true))
            || ($incoming_time && $last_time && $incoming_time < $last_time)) {
            return;
        }
        if ($order->has_status(array('completed', 'cancelled', 'refunded')) && in_array($target, array('pending', 'processing'), true)) {
            return;
        }
        if (($order->has_status('cancelled') && $target === 'completed')
            || ($order->has_status('refunded') && $target !== 'refunded')) {
            return;
        }
        self::$applying_remote = true;
        try {
            if (!$order->has_status($target) && !$order->update_status($target, 'Estado sincronizado desde StockPro 360.', true)) {
                throw new RuntimeException('WooCommerce no pudo guardar el estado del pedido.');
            }
            foreach (array('tracking_number', 'courier') as $field) {
                if (array_key_exists($field, $payload)) {
                    $order->update_meta_data('_stockpro360_' . $field, sanitize_text_field($payload[$field] ?? ''));
                }
            }
            $order->update_meta_data('_stockpro360_fulfillment_status', $status);
            $order->update_meta_data('_stockpro360_last_inbound_event', $event_id);
            if ($incoming_time) {
                $order->update_meta_data('_stockpro360_last_inbound_at', $incoming_time->format('Y-m-d\TH:i:s.uP'));
            }
            $order->save_meta_data();
        } finally {
            self::$applying_remote = false;
        }
    }
}

final class SP360_Connect_Admin {
    public static function menu(): void {
        add_submenu_page(
            'woocommerce',
            'StockPro 360 Connect',
            'StockPro 360 Connect',
            'manage_woocommerce',
            'stockpro360-connect',
            array(__CLASS__, 'render')
        );
    }

    private static function redirect(string $notice, bool $error = false): void {
        wp_safe_redirect(add_query_arg(array(
            'page' => 'stockpro360-connect',
            $error ? 'sp360_error' : 'sp360_notice' => rawurlencode($notice),
        ), admin_url('admin.php')));
        exit;
    }

    public static function pair(): void {
        if (!current_user_can('manage_woocommerce')) {
            wp_die('No autorizado.');
        }
        check_admin_referer('sp360_pair');
        $api = untrailingslashit(esc_url_raw(wp_unslash($_POST['api_base_url'] ?? '')));
        $code = strtoupper(sanitize_text_field(wp_unslash($_POST['pairing_code'] ?? '')));
        if (!str_starts_with($api, 'https://') || !preg_match('/^SP360-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/', $code)) {
            self::redirect('La URL o el código de emparejamiento no son válidos.', true);
        }
        $response = wp_remote_post($api . '/pair', array(
            'timeout' => 25,
            'redirection' => 0,
            'headers' => array('Content-Type' => 'application/json', 'Accept' => 'application/json'),
            'body' => wp_json_encode(array(
                'pairing_code' => $code,
                'site_url' => untrailingslashit(home_url('/')),
                'site_info' => array(
                    'plugin_version' => SP360_CONNECT_VERSION,
                    'wordpress_version' => get_bloginfo('version'),
                    'woocommerce_version' => defined('WC_VERSION') ? WC_VERSION : '',
                    'php_version' => PHP_VERSION,
                    'currency' => get_woocommerce_currency(),
                ),
            )),
        ));
        if (is_wp_error($response)) {
            self::redirect($response->get_error_message(), true);
        }
        $payload = json_decode((string) wp_remote_retrieve_body($response), true);
        if ((int) wp_remote_retrieve_response_code($response) !== 200 || !is_array($payload) || empty($payload['ok'])) {
            self::redirect(sanitize_text_field($payload['error'] ?? 'StockPro rechazó el emparejamiento.'), true);
        }
        try {
            SP360_Connect_Settings::save_pairing($payload, $payload['api_base_url'] ?? $api);
        } catch (Throwable $error) {
            self::redirect($error->getMessage(), true);
        }
        self::redirect('Conexión guardada. Ahora prueba ambas direcciones desde StockPro.');
    }

    public static function toggle(): void {
        if (!current_user_can('manage_woocommerce')) {
            wp_die('No autorizado.');
        }
        check_admin_referer('sp360_toggle');
        $enable = !empty($_POST['enable_sync']);
        $last_health = strtotime((string) SP360_Connect_Settings::get('last_stockpro_health_at', ''));
        if ($enable && (!SP360_Connect_Settings::get('last_inbound_ok', false)
            || !$last_health || $last_health < time() - 15 * MINUTE_IN_SECONDS)) {
            self::redirect('Primero ejecuta la prueba completa desde StockPro.', true);
        }
        SP360_Connect_Settings::update(array('local_sync_enabled' => $enable));
        if ($enable) {
            SP360_Connect_Catalog::schedule_full_sync();
        }
        self::redirect($enable ? 'Sincronización local habilitada.' : 'Sincronización local pausada.');
    }

    public static function sync_catalog(): void {
        if (!current_user_can('manage_woocommerce')) {
            wp_die('No autorizado.');
        }
        check_admin_referer('sp360_sync_catalog');
        if (!SP360_Connect_Settings::enabled()) {
            self::redirect('La sincronización debe estar activa antes de actualizar el catálogo.', true);
        }
        if (SP360_Connect_Catalog::sync_pending()) {
            self::redirect('El catálogo ya se está sincronizando.');
        }
        SP360_Connect_Catalog::schedule_full_sync();
        self::redirect('Sincronización completa del catálogo programada.');
    }

    public static function outbound_test(): void {
        if (!current_user_can('manage_woocommerce')) {
            wp_die('No autorizado.');
        }
        check_admin_referer('sp360_outbound_test');
        $result = SP360_Connect_Client::request('/health', array(
            'site_url' => home_url('/'), 'checked_at' => gmdate('c'),
        ));
        if (is_wp_error($result)) {
            self::redirect($result->get_error_message(), true);
        }
        self::redirect('WooCommerce puede comunicarse con StockPro. Falta confirmar la dirección inversa desde StockPro.');
    }

    public static function render(): void {
        if (!current_user_can('manage_woocommerce')) {
            return;
        }
        $settings = SP360_Connect_Settings::all();
        $paired = SP360_Connect_Settings::paired();
        $enabled = SP360_Connect_Settings::enabled();
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- These query parameters only display sanitized notices after a redirect.
        $notice = isset($_GET['sp360_notice']) && is_string($_GET['sp360_notice'])
            ? sanitize_text_field(rawurldecode(wp_unslash($_GET['sp360_notice'])))
            : '';
        $error = isset($_GET['sp360_error']) && is_string($_GET['sp360_error'])
            ? sanitize_text_field(rawurldecode(wp_unslash($_GET['sp360_error'])))
            : '';
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        ?>
        <div class="wrap">
            <h1>StockPro 360 Connect for WooCommerce</h1>
            <?php if ($notice !== '') : ?>
                <div class="notice notice-success"><p><?php echo esc_html($notice); ?></p></div>
            <?php endif; ?>
            <?php if ($error !== '') : ?>
                <div class="notice notice-error"><p><?php echo esc_html($error); ?></p></div>
            <?php endif; ?>
            <p>StockPro controla catálogo, precios e inventario. Los pedidos de WooCommerce entran en el panel de Pedidos de la Tienda Online.</p>

            <?php if (!$paired) : ?>
                <h2>Emparejar esta tienda</h2>
                <p>Crea la conexión en StockPro y copia solamente la URL del servicio y el código temporal.</p>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <input type="hidden" name="action" value="sp360_pair">
                    <?php wp_nonce_field('sp360_pair'); ?>
                    <table class="form-table" role="presentation">
                        <tr>
                            <th><label for="api_base_url">StockPro API base URL</label></th>
                            <td><input class="regular-text code" type="url" required id="api_base_url" name="api_base_url" placeholder="https://…/functions/v1/woocommerce-connector"></td>
                        </tr>
                        <tr>
                            <th><label for="pairing_code">Código de un solo uso</label></th>
                            <td><input class="regular-text code" type="text" required id="pairing_code" name="pairing_code" placeholder="SP360-0000-0000-0000" autocomplete="off"></td>
                        </tr>
                    </table>
                    <?php submit_button('Emparejar de forma segura'); ?>
                </form>
            <?php else : ?>
                <h2>Estado</h2>
                <table class="widefat striped" style="max-width:900px">
                    <tbody>
                        <tr><th>Conexión</th><td><code><?php echo esc_html($settings['connection_id'] ?? ''); ?></code></td></tr>
                        <tr><th>Plugin</th><td><?php echo esc_html(SP360_CONNECT_VERSION); ?></td></tr>
                        <tr><th>Sitio</th><td><?php echo esc_html(home_url('/')); ?></td></tr>
                        <tr><th>Moneda</th><td><?php echo esc_html($settings['currency_code'] ?? 'USD'); ?></td></tr>
                        <tr><th>Almacén StockPro</th><td><code><?php echo esc_html($settings['warehouse_id'] ?? ''); ?></code></td></tr>
                        <tr><th>Última prueba StockPro → WordPress</th><td><?php echo esc_html($settings['last_stockpro_health_at'] ?? 'Pendiente'); ?></td></tr>
                        <tr><th>Último catálogo</th><td><?php echo esc_html($settings['last_catalog_sync_at'] ?? 'Pendiente'); ?></td></tr>
                        <tr><th>Último pedido</th><td><?php echo esc_html($settings['last_order_sync_at'] ?? 'Pendiente'); ?></td></tr>
                        <tr><th>Sincronización local</th><td><strong><?php echo $enabled ? 'ACTIVA' : 'APAGADA'; ?></strong></td></tr>
                        <?php if (!empty($settings['last_error'])) : ?>
                            <tr><th>Último error</th><td style="color:#b32d2e"><?php echo esc_html($settings['last_error']); ?></td></tr>
                        <?php endif; ?>
                    </tbody>
                </table>
                <div style="display:flex;gap:12px;margin-top:20px;align-items:flex-start">
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <input type="hidden" name="action" value="sp360_outbound_test">
                        <?php wp_nonce_field('sp360_outbound_test'); ?>
                        <?php submit_button('Probar WooCommerce → StockPro', 'secondary', 'submit', false); ?>
                    </form>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                        <input type="hidden" name="action" value="sp360_toggle">
                        <input type="hidden" name="enable_sync" value="<?php echo $enabled ? '0' : '1'; ?>">
                        <?php wp_nonce_field('sp360_toggle'); ?>
                        <?php submit_button($enabled ? 'Pausar sincronización' : 'Habilitar después de probar', $enabled ? 'secondary' : 'primary', 'submit', false); ?>
                    </form>
                    <?php if ($enabled) : ?>
                        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                            <input type="hidden" name="action" value="sp360_sync_catalog">
                            <?php wp_nonce_field('sp360_sync_catalog'); ?>
                            <?php submit_button('Sincronizar catálogo ahora', 'primary', 'submit', false); ?>
                        </form>
                    <?php endif; ?>
                </div>
                <p><em>Los secretos están cifrados y nunca se vuelven a mostrar.</em></p>
            <?php endif; ?>
        </div>
        <?php
    }
}

final class SP360_Connect_Plugin {
    public static function boot(): void {
        if (!class_exists('WooCommerce') || !class_exists('WC_Payment_Gateway')) {
            return;
        }
        require_once __DIR__ . '/class-sp360-customer-wallet.php';
        add_action('before_woocommerce_init', array(__CLASS__, 'declare_hpos'));
        add_action('rest_api_init', array('SP360_Connect_REST', 'register'));
        add_action('admin_menu', array('SP360_Connect_Admin', 'menu'), 90);
        add_action('admin_post_sp360_pair', array('SP360_Connect_Admin', 'pair'));
        add_action('admin_post_sp360_toggle', array('SP360_Connect_Admin', 'toggle'));
        add_action('admin_post_sp360_sync_catalog', array('SP360_Connect_Admin', 'sync_catalog'));
        add_action('admin_post_sp360_outbound_test', array('SP360_Connect_Admin', 'outbound_test'));
        add_action('sp360_catalog_page', array('SP360_Connect_Catalog', 'run_page'), 10, 1);
        add_action('sp360_term_image', array('SP360_Connect_Catalog', 'sync_term_image_job'), 10, 2);
        add_action('sp360_catalog_reconcile', array('SP360_Connect_Catalog', 'schedule_full_sync'));
        add_action('sp360_send_order_event', array('SP360_Connect_Orders', 'send'), 10, 3);
        add_action('sp360_pull_outbox', array('SP360_Connect_Orders', 'pull_outbox'));
        add_action('sp360_orders_reconcile', array('SP360_Connect_Orders', 'reconcile_recent'));
        add_action('woocommerce_checkout_order_processed', array('SP360_Connect_Orders', 'queue'), 20, 1);
        add_action('woocommerce_store_api_checkout_order_processed', array('SP360_Connect_Orders', 'queue_blocks_order'), 20, 1);
        add_action('woocommerce_order_status_changed', array('SP360_Connect_Orders', 'queue_status'), 20, 3);
        add_action('shutdown', array('SP360_Connect_Orders', 'flush_cancellations'), 15);
        add_action('woocommerce_admin_order_data_after_order_details', array('SP360_Connect_Orders', 'render_fulfillment'));
        add_action('woocommerce_order_details_after_order_table', array('SP360_Connect_Orders', 'render_fulfillment'));
        add_action('woocommerce_refund_created', array('SP360_Connect_Orders', 'queue_refund'), 20, 1);
        add_action('woocommerce_created_customer', array('SP360_Connect_Customer_Wallet', 'queue'), 20, 1);
        add_action('profile_update', array('SP360_Connect_Customer_Wallet', 'queue'), 20, 1);
        add_action('sp360_sync_customer', array('SP360_Connect_Customer_Wallet', 'sync'), 10, 1);
        add_action('wp_login', array('SP360_Connect_Customer_Pricing', 'login'), 20, 2);
        add_action('woocommerce_before_calculate_totals', array('SP360_Connect_Customer_Pricing', 'apply_cart'), 20, 1);
        add_filter('woocommerce_product_get_price', array('SP360_Connect_Customer_Pricing', 'filter_price'), 20, 2);
        add_filter('woocommerce_product_get_regular_price', array('SP360_Connect_Customer_Pricing', 'filter_price'), 20, 2);
        add_action('woocommerce_account_dashboard', array('SP360_Connect_Customer_Wallet', 'account_card'), 5);
        add_action('init', array('SP360_Connect_Customer_Wallet', 'register_endpoint'), 8);
        add_filter('woocommerce_account_menu_items', array('SP360_Connect_Customer_Wallet', 'account_menu'), 30);
        add_action('woocommerce_account_'.SP360_Connect_Customer_Wallet::ENDPOINT.'_endpoint', array('SP360_Connect_Customer_Wallet', 'account_page'));
        add_action('admin_post_sp360_wallet_withdraw', array('SP360_Connect_Customer_Wallet', 'withdrawal'));
        add_action('wp_enqueue_scripts', array('SP360_Connect_Customer_Wallet', 'styles'));
        add_action('show_user_profile', array('SP360_Connect_Customer_Wallet', 'admin_profile'));
        add_action('edit_user_profile', array('SP360_Connect_Customer_Wallet', 'admin_profile'));
        add_action('personal_options_update', array('SP360_Connect_Customer_Wallet', 'save_admin_profile'));
        add_action('edit_user_profile_update', array('SP360_Connect_Customer_Wallet', 'save_admin_profile'));
        add_filter('sp360_multicurrency_config', array('SP360_Connect_Currency', 'filter_config'), 20, 1);
        add_filter('sp360_multicurrency_server_quote', array('SP360_Connect_Currency', 'filter_quote'), 20, 4);
        add_filter('woocommerce_payment_gateways', array(__CLASS__, 'payment_gateways'));
        add_action('woocommerce_blocks_payment_method_type_registration', array(__CLASS__, 'register_wallet_blocks'));
        add_action('init', array(__CLASS__, 'schedule_jobs'), 30);
        add_action('init', array(__CLASS__, 'maybe_upgrade'), 40);
    }

    public static function declare_hpos(): void {
        if (class_exists(Automattic\WooCommerce\Utilities\FeaturesUtil::class)) {
            Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility(
                'custom_order_tables', SP360_CONNECT_FILE, true
            );
        }
    }

    public static function payment_gateways(array $gateways): array {
        $gateways[] = 'SP360_Connect_Wallet_Gateway';
        return $gateways;
    }

    public static function register_wallet_blocks($registry): void {
        if (class_exists('SP360_Connect_Wallet_Blocks')) {
            $registry->register(new SP360_Connect_Wallet_Blocks());
        }
    }

    public static function schedule_jobs(): void {
        if (!function_exists('as_next_scheduled_action')) {
            return;
        }
        if (!as_next_scheduled_action('sp360_catalog_reconcile', array(), 'stockpro360-connect')) {
            as_schedule_recurring_action(time() + 120, 15 * MINUTE_IN_SECONDS, 'sp360_catalog_reconcile', array(), 'stockpro360-connect');
        }
        if (!as_next_scheduled_action('sp360_pull_outbox', array(), 'stockpro360-connect')) {
            as_schedule_recurring_action(time() + 60, 60, 'sp360_pull_outbox', array(), 'stockpro360-connect');
        }
        if (!as_next_scheduled_action('sp360_orders_reconcile', array(), 'stockpro360-connect')) {
            as_schedule_recurring_action(time() + 180, 15 * MINUTE_IN_SECONDS, 'sp360_orders_reconcile', array(), 'stockpro360-connect');
        }
    }

    public static function maybe_upgrade(): void {
        $installed = (string) get_option('sp360_connect_plugin_version', '');
        if ($installed === SP360_CONNECT_VERSION) {
            return;
        }
        update_option('sp360_connect_plugin_version', SP360_CONNECT_VERSION, false);
        flush_rewrite_rules(false);
        if (SP360_Connect_Settings::enabled()) {
            SP360_Connect_Catalog::schedule_full_sync();
        }
    }

    public static function activate(): void {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $charset = $wpdb->get_charset_collate();
        dbDelta("CREATE TABLE {$wpdb->prefix}sp360_nonces (
            key_id varchar(36) NOT NULL,
            nonce varchar(100) NOT NULL,
            expires_at datetime NOT NULL,
            created_at datetime NOT NULL,
            PRIMARY KEY  (key_id, nonce),
            KEY expires_at (expires_at)
        ) {$charset};");
        dbDelta("CREATE TABLE {$wpdb->prefix}sp360_product_links (
            stockpro_product_id varchar(36) NOT NULL,
            wc_product_id bigint unsigned NOT NULL,
            stockpro_version varchar(64) NULL,
            updated_at datetime NOT NULL,
            PRIMARY KEY  (stockpro_product_id),
            UNIQUE KEY wc_product_id (wc_product_id)
        ) {$charset};");
        update_option('sp360_connect_plugin_version', SP360_CONNECT_VERSION, false);
        add_rewrite_endpoint('mi-billetera', EP_ROOT | EP_PAGES);
        flush_rewrite_rules(false);
    }
}

register_activation_hook(__FILE__, array('SP360_Connect_Plugin', 'activate'));
add_action('plugins_loaded', array('SP360_Connect_Plugin', 'boot'), 20);
