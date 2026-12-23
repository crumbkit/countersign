use super::duration;

#[test]
fn a_duration_reads_as_whole_seconds_up_to_8_hours() {
    assert_eq!(duration("2h"), Ok(7200));
    assert_eq!(duration("1h 30m"), Ok(5400));
    assert_eq!(duration("8h"), Ok(28_800));
    assert_eq!(duration("1s"), Ok(1));
}

#[test]
fn a_duration_past_8_hours_zero_or_fractional_is_refused() {
    assert!(duration("8h 1s").is_err());
    assert!(duration("0s").is_err());
    assert!(duration("1.5s").is_err());
    assert!(duration("two hours").is_err());
}

/// About one request ID in 64 starts with `-`, because IDs are base64url.
#[test]
fn an_id_that_starts_with_a_hyphen_is_read_as_the_id() {
    use clap::Parser as _;

    use super::{Cli, Resource};

    for words in [
        &["countersign", "wait", "-qX3x9QmZt2bW7cVnR4pLs", "--json"][..],
        &["countersign", "wait", "--json", "-qX3x9QmZt2bW7cVnR4pLs"][..],
        &[
            "countersign",
            "withdraw",
            "--port",
            "9000",
            "-qX3x9QmZt2bW7cVnR4pLs",
        ][..],
    ] {
        let cli = Cli::try_parse_from(words).unwrap();
        let (Resource::Wait(args) | Resource::Withdraw(args)) = cli.resource else {
            panic!("parsed another command");
        };
        let id = args.id;
        assert_eq!(id, "-qX3x9QmZt2bW7cVnR4pLs");
    }
}
