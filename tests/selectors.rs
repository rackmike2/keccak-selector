use selectors::keccak::keccak256;
use selectors::{hex, selector, selector_hex, ParseError, SelectorIndex, Signature};

#[test]
fn empty_input_matches_known_digest() {
    assert_eq!(
        hex(&keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn ascii_input_matches_known_digest() {
    assert_eq!(
        hex(&keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn erc20_selectors_are_stable() {
    assert_eq!(selector_hex("transfer(address,uint256)").unwrap(), "0xa9059cbb");
    assert_eq!(selector_hex("balanceOf(address)").unwrap(), "0x70a08231");
    assert_eq!(selector_hex("totalSupply()").unwrap(), "0x18160ddd");
}

#[test]
fn whitespace_is_normalised_before_hashing() {
    let spaced = selector("transfer(address, uint256)").unwrap();
    let tight = selector("transfer(address,uint256)").unwrap();
    assert_eq!(spaced, tight);
}

#[test]
fn canonical_form_round_trips() {
    let parsed = Signature::parse(" approve ( address , uint256 ) ").unwrap();
    assert_eq!(parsed.canonical(), "approve(address,uint256)");
    assert_eq!(parsed.params().len(), 2);
    assert_eq!(parsed.name(), "approve");
}

#[test]
fn malformed_signatures_are_rejected() {
    assert_eq!(Signature::parse("   ").unwrap_err(), ParseError::Empty);
    assert_eq!(Signature::parse("transfer").unwrap_err(), ParseError::MissingParens);
    assert_eq!(Signature::parse("(uint256)").unwrap_err(), ParseError::MissingName);
    assert_eq!(Signature::parse("f(tuple(address))").unwrap_err(), ParseError::NestedParens);
    assert_eq!(Signature::parse("f(address,)").unwrap_err(), ParseError::EmptyParam);
}

#[test]
fn index_deduplicates_and_sorts() {
    let mut index = SelectorIndex::new();
    index.insert("transfer(address,uint256)").unwrap();
    index.insert("transfer(address, uint256)").unwrap();
    index.insert("balanceOf(address)").unwrap();
    assert_eq!(index.len(), 2);
    assert_eq!(index.lookup("balanceOf(address)").unwrap(), [0x70, 0xa0, 0x82, 0x31]);
    let names: Vec<&str> = index.sorted().iter().map(|(signature, _)| *signature).collect();
    assert_eq!(names, vec!["balanceOf(address)", "transfer(address,uint256)"]);
}
