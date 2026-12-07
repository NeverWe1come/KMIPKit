//! Calls that read and change the attributes of managed objects.

use super::Call;
use crate::client::Client;
use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::operations::{
    AddAttributeRequest, AdjustAttributeRequest, AdjustmentValue, AttributeReference,
    DeleteAttributeRequest, GetAttributeListRequest, GetAttributesRequest, ModifyAttributeRequest,
    SetAttributeRequest,
};
use crate::spec::AdjustmentType;

impl Client {
    /// *Get Attributes*: returns attributes of an object: those asked for
    /// with [`attribute`](Call::attribute), or all of them.
    pub fn get_attributes(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, GetAttributesRequest> {
        self.call(GetAttributesRequest {
            unique_identifier: Some(unique_identifier.into()),
            attribute_references: Vec::new(),
        })
    }

    /// *Get Attribute List*: returns which attributes an object has.
    pub fn get_attribute_list(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, GetAttributeListRequest> {
        self.call(GetAttributeListRequest {
            unique_identifier: Some(unique_identifier.into()),
        })
    }

    /// *Add Attribute*: gives an object an attribute, or one more value of
    /// an attribute that can have several.
    pub fn add_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: Attribute,
    ) -> Call<'_, AddAttributeRequest> {
        self.call(AddAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            new_attribute: attribute,
        })
    }

    /// *Set Attribute*: gives an attribute of an object this value, whether
    /// it had one or not.
    pub fn set_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: Attribute,
    ) -> Call<'_, SetAttributeRequest> {
        self.call(SetAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            new_attribute: attribute,
        })
    }

    /// *Modify Attribute*: changes the value of an attribute an object has.
    pub fn modify_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: Attribute,
    ) -> Call<'_, ModifyAttributeRequest> {
        self.call(ModifyAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            current_attribute: None,
            new_attribute: attribute,
        })
    }

    /// *Delete Attribute*: removes an attribute from an object.
    pub fn delete_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: impl Into<AttributeReference>,
    ) -> Call<'_, DeleteAttributeRequest> {
        self.call(DeleteAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            current_attribute: None,
            attribute_reference: Some(attribute.into()),
        })
    }

    /// *Adjust Attribute*: increments, decrements or negates a numeric
    /// attribute on the server. KMIP 3.0.
    pub fn adjust_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: impl Into<AttributeReference>,
        adjustment: AdjustmentType,
    ) -> Call<'_, AdjustAttributeRequest> {
        self.call(AdjustAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            attribute_reference: attribute.into(),
            adjustment_type: adjustment.into(),
            adjustment_value: None,
        })
    }
}

impl Call<'_, GetAttributesRequest> {
    /// Asks for this attribute; for example, `Tag::State`.
    pub fn attribute(mut self, attribute: impl Into<AttributeReference>) -> Self {
        self.request.attribute_references.push(attribute.into());
        self
    }
}

impl Call<'_, ModifyAttributeRequest> {
    /// Says which value to change, for an attribute that has several.
    pub fn replacing(mut self, current: Attribute) -> Self {
        self.request.current_attribute = Some(current);
        self
    }
}

impl Call<'_, AdjustAttributeRequest> {
    /// Adjusts by this amount instead of by one.
    pub fn by(mut self, amount: AdjustmentValue) -> Self {
        self.request.adjustment_value = Some(amount);
        self
    }
}
