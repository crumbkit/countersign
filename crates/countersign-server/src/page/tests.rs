use super::Secrets;

#[test]
fn one_secret_reads_the_secret_and_this_secret() {
    let words = Secrets::of(1);
    assert_eq!(words.counted, "1 secret");
    assert_eq!(words.the, "the secret");
    assert_eq!(words.these, "this secret");
}

#[test]
fn two_secrets_read_the_secrets_and_these_secrets() {
    let words = Secrets::of(2);
    assert_eq!(words.counted, "2 secrets");
    assert_eq!(words.the, "the secrets");
    assert_eq!(words.these, "these secrets");
}
