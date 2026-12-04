use super::super::typed_attributes_catalog_generated::{
    ATTRIBUTE_DEFINITIONS, is_catalogued_attribute_tag,
};

#[test]
fn generated_attribute_definitions_match_the_catalog() {
    assert_ne!(ATTRIBUTE_DEFINITIONS, []);
    for &(tag, value_kind) in ATTRIBUTE_DEFINITIONS {
        assert!(is_catalogued_attribute_tag(tag));
        assert_ne!(value_kind, "");
    }
}
