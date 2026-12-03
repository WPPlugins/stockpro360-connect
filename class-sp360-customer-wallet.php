<?php
defined('ABSPATH') || exit;

final class SP360_Connect_Customer_Wallet {
    public const ENDPOINT = 'mi-billetera';

    private static function payload(int $user_id): array {
        $user = get_userdata($user_id);
        if (!$user) return array();
        return array('id'=>$user_id,'email'=>sanitize_email($user->user_email),
            'first_name'=>sanitize_text_field((string)(get_user_meta($user_id,'billing_first_name',true) ?: $user->first_name)),
            'last_name'=>sanitize_text_field((string)(get_user_meta($user_id,'billing_last_name',true) ?: $user->last_name)),
            'phone'=>sanitize_text_field((string)get_user_meta($user_id,'billing_phone',true)));
    }
    public static function sync(int $user_id): bool {
        if ($user_id<=0 || !SP360_Connect_Settings::enabled()) return false;
        $payload=self::payload($user_id); if (!$payload) return false;
        $result=SP360_Connect_Client::request('/customers',array('customer'=>$payload));
        if (is_wp_error($result)) { SP360_Connect_Settings::update(array('last_error'=>$result->get_error_message())); return false; }
        $tier=sanitize_key((string)($result['tier']??'regular'));
        if(!in_array($tier,array('regular','wholesale','vip'),true))$tier='regular';
        delete_user_meta($user_id,'_sp360_wallet_balance_cache');
        update_user_meta($user_id,'_sp360_customer_tier',$tier);
        update_user_meta($user_id,'_sp360_customer_tier_synced_at',time());
        update_user_meta($user_id,'_sp360_customer_linked_at',gmdate('c')); return true;
    }
    public static function queue(int $user_id): void {
        if (function_exists('as_enqueue_async_action')) as_enqueue_async_action('sp360_sync_customer',array($user_id),'stockpro360-connect');
        else self::sync($user_id);
    }
    public static function balance(int $user_id,bool $refresh=false): float {
        if ($user_id<=0 || !SP360_Connect_Settings::enabled()) return 0.0;
        $cached=get_user_meta($user_id,'_sp360_wallet_balance_cache',true);
        if (!$refresh && is_array($cached) && (int)($cached['expires']??0)>time()) return max(0.0,(float)($cached['balance']??0));
        self::sync($user_id);
        $result=SP360_Connect_Client::request('/wallet/balance',array('wc_customer_id'=>$user_id));
        if (is_wp_error($result)) return 0.0;
        $balance=max(0.0,(float)($result['balance_usd']??0));
        update_user_meta($user_id,'_sp360_wallet_balance_cache',array('balance'=>$balance,'expires'=>time()+30)); return $balance;
    }
    public static function amount_usd(float $amount,string $currency): float {
        $currency=strtoupper($currency); if ($currency==='USD') return round($amount,2);
        $config=SP360_Connect_Client::request('/storefront-config');
        if (is_wp_error($config)) throw new RuntimeException('No se pudo obtener la tasa de StockPro.');
        foreach((array)($config['rates']??array()) as $rate) if(strtoupper((string)($rate['currency_code']??''))===$currency && (float)($rate['rate']??0)>0) return round($amount/(float)$rate['rate'],2);
        throw new RuntimeException('No existe una tasa vigente para '.esc_html(sanitize_text_field($currency)).'.');
    }
    public static function operate(int $user_id,string $key,string $type,float $amount,string $currency,int $order_id=0,array $metadata=array()) {
        self::sync($user_id);
        $result=SP360_Connect_Client::request('/wallet/operation',array('wc_customer_id'=>$user_id,'operation_key'=>sanitize_key($key),
            'operation_type'=>$type,'amount_usd'=>self::amount_usd($amount,$currency),'wc_order_id'=>$order_id?:null,'metadata'=>$metadata));
        if(!is_wp_error($result)) delete_user_meta($user_id,'_sp360_wallet_balance_cache'); return $result;
    }
    public static function account_card(): void {
        if(!is_user_logged_in()||!SP360_Connect_Settings::enabled()) return;
        $balance = self::balance(get_current_user_id());
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- This only selects a predefined notice. The withdrawal form checks its own nonce.
        $notice = isset($_GET['sp360_wallet']) ? sanitize_key(wp_unslash($_GET['sp360_wallet'])) : '';
        echo '<section class="sp360-wallet-card"><small>'.esc_html__('SALDO EN STOCKPRO 360','stockpro360-connect').'</small><h2>$'.esc_html(number_format($balance,2)).' USD</h2><p>'.esc_html__('Disponible para compras en esta tienda. StockPro 360 mantiene el saldo maestro.','stockpro360-connect').'</p>';
        if($notice==='requested') echo '<p class="sp360-wallet-ok">'.esc_html__('Solicitud enviada. El comercio coordinará el pago manual.','stockpro360-connect').'</p>';
        if($notice==='error') echo '<p class="sp360-wallet-error">'.esc_html__('No se pudo enviar la solicitud. Revisa los datos o contacta al comercio.','stockpro360-connect').'</p>';
        if($balance>0){ echo '<details><summary>'.esc_html__('Solicitar retiro manual','stockpro360-connect').'</summary><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="sp360_wallet_withdraw">'; wp_nonce_field('sp360_wallet_withdraw');
            echo '<label>'.esc_html__('Importe USD','stockpro360-connect').'<input type="number" name="amount" min="0.01" max="'.esc_attr((string)$balance).'" step="0.01" required></label><label>'.esc_html__('Red o método','stockpro360-connect').'<input type="text" name="network" maxlength="50" placeholder="TRC-20, BEP-20…"></label><label>'.esc_html__('Dirección o datos para recibir','stockpro360-connect').'<input type="text" name="destination" minlength="8" maxlength="300" required></label><button type="submit">'.esc_html__('Solicitar retiro','stockpro360-connect').'</button></form></details>'; }
        echo '</section>';
    }
    public static function register_endpoint(): void {
        add_rewrite_endpoint(self::ENDPOINT, EP_ROOT | EP_PAGES);
    }
    public static function account_menu(array $items): array {
        if (!SP360_Connect_Settings::enabled()) return $items;
        $wallet = array(self::ENDPOINT => __('Mi billetera', 'stockpro360-connect'));
        $result = array();
        foreach ($items as $key => $label) {
            if ($key === 'customer-logout') $result += $wallet;
            $result[$key] = $label;
        }
        if (!isset($result[self::ENDPOINT])) $result += $wallet;
        return $result;
    }
    public static function account_page(): void {
        if (!is_user_logged_in() || !SP360_Connect_Settings::enabled()) {
            echo '<p>'.esc_html__('La billetera no está disponible en este momento.', 'stockpro360-connect').'</p>';
            return;
        }
        echo '<div class="sp360-wallet-page"><header><small>'.esc_html__('MI CUENTA', 'stockpro360-connect').'</small><h2>'.esc_html__('Mi billetera', 'stockpro360-connect').'</h2><p>'.esc_html__('Consulta tu saldo para compras o solicita al comercio un retiro manual.', 'stockpro360-connect').'</p></header>';
        self::account_card();
        echo '<p class="sp360-wallet-help">'.esc_html__('La solicitud no descuenta el saldo hasta que el comercio la revise y marque el pago como realizado.', 'stockpro360-connect').'</p></div>';
    }
    public static function withdrawal(): void {
        if(!is_user_logged_in()||!check_admin_referer('sp360_wallet_withdraw')) wp_die('Solicitud inválida.',403);
        $amount=isset($_POST['amount'])?(float)sanitize_text_field(wp_unslash($_POST['amount'])):0.0;
        $result=SP360_Connect_Client::request('/wallet/withdrawal',array('wc_customer_id'=>get_current_user_id(),'amount_usd'=>$amount,
            'network'=>sanitize_text_field(wp_unslash($_POST['network']??'')),'destination'=>sanitize_text_field(wp_unslash($_POST['destination']??''))));
        $target=function_exists('wc_get_account_endpoint_url')?wc_get_account_endpoint_url(self::ENDPOINT):wc_get_page_permalink('myaccount');
        wp_safe_redirect(add_query_arg('sp360_wallet',is_wp_error($result)?'error':'requested',$target)); exit;
    }
    public static function styles(): void {
        if(!is_account_page())return; wp_register_style('sp360-connect-wallet',false,array(),SP360_CONNECT_VERSION);wp_enqueue_style('sp360-connect-wallet');
        wp_add_inline_style('sp360-connect-wallet','.sp360-wallet-page>header{margin:0 0 20px}.sp360-wallet-page>header small,.sp360-wallet-card small{font-weight:800;letter-spacing:.1em;color:#087f69}.sp360-wallet-page>header h2{margin:6px 0 8px;font-size:clamp(28px,4vw,40px)}.sp360-wallet-page>header p,.sp360-wallet-help{color:#587087}.sp360-wallet-card{margin:0 0 18px;padding:clamp(20px,4vw,30px);border:1px solid #cbddea;border-radius:20px;background:linear-gradient(135deg,#f5faff,#eefaf6);color:#12385e;box-shadow:0 14px 34px rgba(18,56,94,.08)}.sp360-wallet-card h2{margin:8px 0;font-size:clamp(32px,7vw,48px)}.sp360-wallet-card p{margin:0;color:#587087}.sp360-wallet-card details{margin-top:20px;padding-top:16px;border-top:1px solid #cbddea}.sp360-wallet-card summary{cursor:pointer;font-weight:800}.sp360-wallet-card form{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-top:16px}.sp360-wallet-card label{display:grid;gap:7px;font-weight:700}.sp360-wallet-card label:last-of-type{grid-column:1/-1}.sp360-wallet-card input{width:100%;min-height:48px;padding:9px 12px;border:1px solid #aec5d8;border-radius:10px;background:#fff;color:#12385e}.sp360-wallet-card button{grid-column:1/-1;min-height:50px;border:0;border-radius:10px;background:#155b94;color:#fff;font-weight:800}.sp360-wallet-card button:hover{background:#0f4a7a}.sp360-wallet-ok{margin-top:12px!important;color:#087f69!important;font-weight:700}.sp360-wallet-error{margin-top:12px!important;color:#b42318!important;font-weight:700}@media(max-width:600px){.sp360-wallet-card form{grid-template-columns:1fr}.sp360-wallet-card label:last-of-type,.sp360-wallet-card button{grid-column:auto}}@media(prefers-color-scheme:dark){.sp360-wallet-card{border-color:#294257;background:linear-gradient(135deg,#0d1b2a,#10283a);color:#f5f8fb}.sp360-wallet-card p,.sp360-wallet-page>header p,.sp360-wallet-help{color:#a9bdcd}.sp360-wallet-card input{border-color:#36546b;background:#091522;color:#f5f8fb}}');
    }
    public static function admin_profile($user):void{
        if(!current_user_can('manage_woocommerce')||!SP360_Connect_Settings::enabled())return;$balance=self::balance((int)$user->ID,true);
        echo '<h2>'.esc_html__('Saldo StockPro 360','stockpro360-connect').'</h2><table class="form-table"><tr><th>'.esc_html__('Saldo actual','stockpro360-connect').'</th><td><strong>$'.esc_html(number_format($balance,2)).' USD</strong></td></tr><tr><th><label for="sp360_adjust_amount">'.esc_html__('Ajustar saldo','stockpro360-connect').'</label></th><td><input type="number" step="0.01" name="sp360_adjust_amount" id="sp360_adjust_amount" value="0"><p class="description">'.esc_html__('Positivo acredita; negativo descuenta.','stockpro360-connect').'</p><input type="text" class="regular-text" name="sp360_adjust_note" placeholder="Motivo obligatorio"></td></tr></table>';wp_nonce_field('sp360_adjust_wallet_'.$user->ID,'sp360_adjust_wallet_nonce');
    }
    public static function save_admin_profile(int $user_id):void{
        if(!current_user_can('manage_woocommerce')||!isset($_POST['sp360_adjust_wallet_nonce'])||!wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['sp360_adjust_wallet_nonce'])),'sp360_adjust_wallet_'.$user_id))return;
        $amount=isset($_POST['sp360_adjust_amount'])?(float)sanitize_text_field(wp_unslash($_POST['sp360_adjust_amount'])):0.0;$note=sanitize_text_field(wp_unslash($_POST['sp360_adjust_note']??''));if(abs($amount)<.01||$note==='')return;
        self::operate($user_id,'adjust-'.wp_generate_uuid4(),'adjustment',abs($amount),'USD',0,array('direction'=>$amount<0?'debit':'credit','note'=>$note,'admin_user_id'=>get_current_user_id()));
    }
}

final class SP360_Connect_Customer_Pricing {
    private static bool $refreshing=false;

    public static function login(string $login,$user):void {
        if($user instanceof WP_User) SP360_Connect_Customer_Wallet::sync((int)$user->ID);
    }

    public static function tier(bool $refresh=false):string {
        if(!is_user_logged_in()||!SP360_Connect_Settings::enabled())return 'regular';
        $user_id=get_current_user_id();
        $synced=(int)get_user_meta($user_id,'_sp360_customer_tier_synced_at',true);
        if($refresh && !self::$refreshing && ($synced<=0 || time()-$synced>=60)){
            self::$refreshing=true;
            SP360_Connect_Customer_Wallet::sync($user_id);
            self::$refreshing=false;
        }
        $tier=sanitize_key((string)get_user_meta($user_id,'_sp360_customer_tier',true));
        return in_array($tier,array('wholesale','vip'),true)?$tier:'regular';
    }

    private static function product_price(WC_Product $product,string $tier):?string {
        if($tier==='regular')return null;
        $value=$product->get_meta('_sp360_price_'.$tier,true);
        if($value===''||!is_numeric($value)||(float)$value<0)return null;
        return wc_format_decimal($value,wc_get_price_decimals());
    }

    public static function filter_price($price,$product){
        if(is_admin()&&!wp_doing_ajax())return $price;
        if(!($product instanceof WC_Product))return $price;
        $effective=self::product_price($product,self::tier(false));
        return $effective===null?$price:$effective;
    }

    public static function apply_cart($cart):void {
        if(is_admin()&&!wp_doing_ajax())return;
        if(!is_object($cart)||!method_exists($cart,'get_cart'))return;
        $tier=self::tier(true);
        if($tier==='regular')return;
        foreach($cart->get_cart() as $item){
            $product=$item['data']??null;
            if(!($product instanceof WC_Product))continue;
            $effective=self::product_price($product,$tier);
            if($effective!==null)$product->set_price($effective);
        }
    }
}

final class SP360_Connect_Wallet_Gateway extends WC_Payment_Gateway {
    public function __construct(){ $this->id='sp360_stockpro_balance';$this->method_title=__('Saldo StockPro 360','stockpro360-connect');$this->method_description=__('Paga con el saldo sincronizado desde StockPro 360.','stockpro360-connect');$this->title=__('Saldo StockPro 360','stockpro360-connect');$this->description=__('El importe se descontará de tu saldo disponible.','stockpro360-connect');$this->has_fields=false;$this->supports=array('products','refunds');$this->enabled='yes'; }
    public function is_available(){ if(!parent::is_available()||!is_user_logged_in()||!SP360_Connect_Settings::enabled())return false;$needed=WC()->cart?(float)WC()->cart->get_total('edit'):0;try{$needed=SP360_Connect_Customer_Wallet::amount_usd($needed,get_woocommerce_currency());}catch(Throwable $e){return false;}return SP360_Connect_Customer_Wallet::balance(get_current_user_id())+.001>=$needed; }
    public function process_payment($order_id){$order=wc_get_order($order_id);if(!$order||!$order->get_customer_id())return array('result'=>'failure');$result=SP360_Connect_Customer_Wallet::operate((int)$order->get_customer_id(),'spend-order-'.$order_id,'spend',(float)$order->get_total(),$order->get_currency(),(int)$order_id,array('note'=>'Compra WooCommerce #'.$order->get_order_number()));if(is_wp_error($result)){wc_add_notice(__('No se pudo aplicar el saldo: ','stockpro360-connect').$result->get_error_message(),'error');return array('result'=>'failure');}$order->payment_complete('sp360-wallet-'.sanitize_text_field((string)($result['operation_id']??$order_id)));$order->add_order_note(__('Pagado con saldo StockPro 360.','stockpro360-connect'));WC()->cart->empty_cart();return array('result'=>'success','redirect'=>$this->get_return_url($order));}
    public function process_refund($order_id,$amount=null,$reason=''){$order=wc_get_order($order_id);if(!$order||!$order->get_customer_id()||$amount===null||$amount<=0)return new WP_Error('sp360_refund_invalid','Reembolso inválido.');$key='refund-order-'.$order_id.'-'.wc_format_decimal((float)$order->get_total_refunded(),2).'-'.wc_format_decimal((float)$amount,2);$result=SP360_Connect_Customer_Wallet::operate((int)$order->get_customer_id(),$key,'refund',(float)$amount,$order->get_currency(),(int)$order_id,array('note'=>$reason?:'Reembolso WooCommerce'));return is_wp_error($result)?$result:true;}
}

if (class_exists('Automattic\\WooCommerce\\Blocks\\Payments\\Integrations\\AbstractPaymentMethodType')) {
    final class SP360_Connect_Wallet_Blocks extends Automattic\WooCommerce\Blocks\Payments\Integrations\AbstractPaymentMethodType {
        protected $name = 'sp360_stockpro_balance';
        public function initialize() { $this->settings = array(); }
        public function is_active() {
            if (!is_user_logged_in() || !SP360_Connect_Settings::enabled()) return false;
            return SP360_Connect_Customer_Wallet::balance(get_current_user_id()) > 0;
        }
        public function get_payment_method_script_handles() {
            $handle = 'sp360-connect-wallet-blocks';
            wp_register_script($handle, plugins_url('sp360-wallet-blocks.js', SP360_CONNECT_FILE),
                array('wc-blocks-registry','wc-settings','wp-element','wp-html-entities'), SP360_CONNECT_VERSION, true);
            return array($handle);
        }
        public function get_payment_method_data() {
            $balance = is_user_logged_in() ? SP360_Connect_Customer_Wallet::balance(get_current_user_id()) : 0;
            $gateway = new SP360_Connect_Wallet_Gateway();
            return array('title'=>__('Saldo StockPro 360','stockpro360-connect'),
                'description'=>__('Usa tu saldo disponible, administrado de forma segura por StockPro 360.','stockpro360-connect'),
                'balance_usd'=>$balance,'available'=>$gateway->is_available(),
                'supports'=>array('products','refunds'));
        }
    }
}
