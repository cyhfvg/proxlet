use proxlet::connector::Target;

#[test]
fn formats_ipv6_authority() {
    assert_eq!(Target::new("::1", 443).authority(), "[::1]:443");
}

#[test]
fn stores_a_bracketed_ipv6_host_without_brackets() {
    let target = Target::new("[::1]", 443);
    assert_eq!(target.host, "::1");
    assert_eq!(target.authority(), "[::1]:443");
}
