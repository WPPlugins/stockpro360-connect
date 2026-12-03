( function () {
    const registry = window.wc && window.wc.wcBlocksRegistry;
    const settingsApi = window.wc && window.wc.wcSettings;
    const element = window.wp && window.wp.element;
    if ( ! registry || ! settingsApi || ! element ) return;
    const settings = settingsApi.getSetting( 'sp360_stockpro_balance_data', {} );
    const label = element.createElement( 'span', null, settings.title || 'Saldo StockPro 360' );
    const Content = function () {
        return element.createElement( 'div', { className: 'sp360-wallet-block-description' },
            element.createElement( 'p', null, settings.description || '' ),
            element.createElement( 'strong', null, '$' + Number( settings.balance_usd || 0 ).toFixed( 2 ) + ' USD disponibles' )
        );
    };
    registry.registerPaymentMethod( {
        name: 'sp360_stockpro_balance', label: label,
        content: element.createElement( Content ), edit: element.createElement( Content ),
        canMakePayment: function () { return settings.available === true; },
        ariaLabel: settings.title || 'Saldo StockPro 360',
        supports: { features: settings.supports || [ 'products' ] }
    } );
}() );
