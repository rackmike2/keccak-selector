use selectors::selector_hex;

#[test]
fn more_mainnet_selectors() {
    assert_eq!(selector_hex("approve(address,uint256)").unwrap(), "0x095ea7b3");
    assert_eq!(
        selector_hex("transferFrom(address,address,uint256)").unwrap(),
        "0x23b872dd"
    );
    assert_eq!(selector_hex("allowance(address,address)").unwrap(), "0xdd62ed3e");
}

#[test]
fn array_parameters_are_hashed_verbatim() {
    let selector = selector_hex("balanceOfBatch(address[],uint256[])").unwrap();
    assert!(selector.starts_with("0x"));
    assert_eq!(selector.len(), 10);
}
