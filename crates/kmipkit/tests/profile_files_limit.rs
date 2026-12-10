//! The bound on the profiles one program loads (`profiles::MAX_LOADED`):
//! in a test binary of its own, since it fills the process's set.

use kmipkit::profiles::{self, Error};

#[test]
fn no_more_than_max_loaded_profiles_are_loaded() {
    let text = |n: usize| {
        format!(
            "format: 1\nproduct: Bounded {n}\nversions: [\"1.0.0\"]\nsource: a test\nsettings: []\n"
        )
    };
    for n in 0..profiles::MAX_LOADED {
        profiles::load_str(&text(n)).unwrap();
    }
    // What is loaded already is still given.
    assert!(profiles::load_str(&text(0)).is_ok());
    match profiles::load_str(&text(profiles::MAX_LOADED)) {
        Err(Error::Load(error)) => assert!(error.message.contains("the most"), "{error}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        profiles::tables().len(),
        profiles::ALL.len() + profiles::MAX_LOADED
    );
}
