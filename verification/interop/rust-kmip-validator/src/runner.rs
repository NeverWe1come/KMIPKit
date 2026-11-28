//! Policy guards and dispatch; every call to the library performs one exchange.
use crate::adapters;
use crate::models::{Case, CaseResult, Connection};
use kmipkit::Client;

fn reference(case: &Case) -> String {
    case.normative_refs.first().map_or_else(
        || "OASIS KMIP §6".to_owned(),
        |r| format!("{} §{}", r.document, r.section),
    )
}

pub(crate) fn classify(case: &Case, connection: &Connection) -> Option<CaseResult> {
    if !case
        .execution
        .protocol_versions
        .contains(&connection.protocol_version)
    {
        return Some(CaseResult::non_run(
            case,
            "not_run",
            format!("not_applicable: selected version; {}", reference(case)),
        ));
    }
    if connection.protocol_version == "2.0"
        && case.execution.mode == "server_exchange"
        && [
            "Ping",
            "Process",
            "Query Asynchronous Requests",
            "Set Defaults",
        ]
        .contains(&case.operation.as_str())
    {
        return Some(CaseResult::non_run(case, "not_run", "not_applicable: operation absent from OASIS KMIP 2.0 Specification §§6.1, 11.36 operation inventories".to_owned()));
    }
    if (case.execution.mutation != "read_only"
        || ["Login", "Logout", "Delegated Login", "Log"].contains(&case.operation.as_str()))
        && !connection.execution_policy.allow_mutations
    {
        return Some(CaseResult::non_run(
            case,
            "policy_restricted",
            "mutations require explicit opt-in".to_owned(),
        ));
    }
    if case.case_id == "test-query-username-password-credential"
        && connection
            .authentication
            .as_ref()
            .and_then(|a| a.username_password.as_ref())
            .is_none()
    {
        return Some(CaseResult::non_run(
            case,
            "not_run",
            "the recipe requires a route with configured Request Header Authentication".to_owned(),
        ));
    }
    if case.requires["workflow_type"] == "server_to_client" {
        return (!crate::incoming::route_available(connection)).then(|| {
            CaseResult::non_run(
                case,
                "not_run",
                "no Rust incoming recipe for the selected API, version or transport".to_owned(),
            )
        });
    }
    if connection.api_level == "generic-ttlv"
        && case.execution.mode != "local_model"
        && !crate::generic::supports(case, connection)
    {
        return Some(CaseResult::non_run(
            case,
            "not_run",
            "no equivalent generic TTLV exchange recipe for this case or connection".to_owned(),
        ));
    }
    if connection.api_level == "fluent"
        && case.execution.mode != "local_model"
        && !crate::fluent::supports(case)
    {
        return Some(CaseResult::non_run(
            case,
            "not_run",
            format!(
                "no equivalent Rust Fluent request recipe for operation {:?} (workflow {:?})",
                case.operation,
                case.requires["workflow_type"]
            ),
        ));
    }
    None
}

fn result_from_observation(
    case: &Case,
    connection: &Connection,
    observed: &crate::driver::Observed,
) -> CaseResult {
    let mut result = observed_result(case, observed.status, observed.reason);
    if case.case_id == "test-query-attestation-nonce"
        && observed.status == 0
        && !observed.usable_nonce
    {
        result.status = "failed";
        result.server_compatibility = "unknown";
        "Query did not return a usable Nonce".clone_into(&mut result.diagnostic);
    }
    if case.case_id == "test-op-query"
        && observed.status == 0
        && observed.query_operation_count.is_none()
    {
        result.status = "failed";
        result.server_compatibility = "unknown";
        "Query did not advertise any operations".clone_into(&mut result.diagnostic);
    }
    mark_query_payload_mismatch(
        case,
        observed.status,
        &observed.nonempty_structure_tags,
        &mut result,
    );
    if case.requires["workflow_type"] == "async_cancel" && observed.status == 0 {
        let expected = match case.requires["protocol_scenario"]["expected"]["cancel_response_value"]
            .as_str()
        {
            Some("Canceled") => Some(1),
            Some("Unable to Cancel") => Some(2),
            Some("Completed") => Some(3),
            Some("Failed") => Some(4),
            Some("Unavailable") => Some(5),
            _ => None,
        };
        if observed.validity != expected {
            result.status = "failed";
            result.library_correctness = "failed";
            result.server_compatibility = "unknown";
            "Cancel response did not preserve the selected Cancellation Result"
                .clone_into(&mut result.diagnostic);
        }
    }
    if case.requires["base_object"] == "Attribute"
        && observed.status == 0
        && !observed.fixture_attribute_returned
    {
        result.status = "failed";
        result.server_compatibility = "unknown";
        "Get Attributes did not return the registered vendor value"
            .clone_into(&mut result.diagnostic);
    }
    if connection.api_level == "generic-ttlv" {
        "generic TTLV asynchronous target request and response validated"
            .clone_into(&mut result.diagnostic);
    }
    if connection.api_level == "high-level" {
        result.actual_api_level = Some(if observed.used_high_level {
            "high-level"
        } else {
            "typed-protocol"
        });
    }
    result
}

fn mark_query_payload_mismatch(
    case: &Case,
    status: u32,
    structure_tags: &[u32],
    result: &mut CaseResult,
) {
    let Some(tag) = case.requires["query_result_tag"]
        .as_str()
        .and_then(|value| value.parse::<u32>().ok())
    else {
        return;
    };
    if case.operation == "Query" && status == 0 && !structure_tags.contains(&tag) {
        result.status = "failed";
        result.server_compatibility = "unknown";
        "Query did not return the requested nonempty structure".clone_into(&mut result.diagnostic);
    }
}

pub(crate) fn run_case(case: &Case, connection: &Connection, client: &mut Client) -> CaseResult {
    if let Some(result) = classify(case, connection) {
        return result;
    }
    if case.execution.mode == "local_model" {
        let passed = adapters::verify_local(case, &connection.protocol_version);
        let mut result = CaseResult::non_run(
            case,
            if passed { "passed" } else { "failed" },
            "local model validation only; server not checked".to_owned(),
        );
        result.library_correctness = if passed { "passed" } else { "failed" };
        return result;
    }
    if connection.api_level == "generic-ttlv"
        && !matches!(case.operation.as_str(), "Poll" | "Cancel")
        && case.requires["workflow_type"] != "async_cancel"
    {
        return crate::generic::run(case, connection);
    }
    let start = std::time::Instant::now();
    let (result, clean) = crate::recipes::execute(case, connection, client);
    let rotate_boundary =
        case.operation == "Locate" && case.requires["rotate_attribute_ttlv"].is_string();
    let mut output = match result {
        Ok(observed) => result_from_observation(case, connection, &observed),
        Err(crate::recipes::Failure::LocalRejection(reason)) => {
            let mut result = CaseResult::non_run(case, "not_run", reason.to_owned());
            result.library_correctness = "passed";
            result
        }
        Err(crate::recipes::Failure::Prerequisite(reason)) => {
            CaseResult::non_run(case, "not_run", format!("{reason}; {}", reference(case)))
        }
        Err(crate::recipes::Failure::Assertion(reason)) => {
            let mut result = CaseResult::non_run(case, "failed", reason.to_owned());
            result.library_correctness = "failed";
            result
        }
        Err(crate::recipes::Failure::ObservedAssertion(observed, reason)) => {
            let mut result = result_from_observation(case, connection, &observed);
            result.status = "failed";
            result.server_compatibility = "unknown";
            reason.clone_into(&mut result.diagnostic);
            result
        }
        Err(crate::recipes::Failure::Library(error)) => {
            if let Some(result) = error.server_operation_result() {
                observed_result(
                    case,
                    result.status().raw(),
                    result.reason().map(kmipkit::ResultReason::raw),
                )
            } else if case.requires["expected_status"] == "NotSent"
                && error.delivery_state() == Some(kmipkit::RequestDeliveryState::NotSent)
                && (!rotate_boundary
                    || error.cause_category() == Some(kmipkit::ClientCauseCategory::InvalidInput))
            {
                let mut result = CaseResult::non_run(
                    case,
                    "passed",
                    "version boundary rejected before sending; server not checked".to_owned(),
                );
                result.library_correctness = "passed";
                if rotate_boundary
                    && connection.api_level == "high-level"
                    && connection.authentication.is_none()
                {
                    // This recipe calls Client::locate_with_options directly.
                    result.actual_api_level = Some("high-level");
                }
                result
            } else {
                CaseResult::non_run(
                    case,
                    "failed",
                    format!(
                        "local {:?} ({error}); delivery={:?}; request not retried",
                        error.category(),
                        error.delivery_state()
                    ),
                )
            }
        }
    };
    output.duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    if !clean {
        output.diagnostic.push_str("; owned-object cleanup failed");
        output.status = "failed";
    }
    output
}

pub(crate) fn observed_result(case: &Case, status: u32, reason: Option<u32>) -> CaseResult {
    let expected_failure = case.requires["expected_status"] == "OperationFailed"
        || case.requires["workflow_type"] == "async_unknown_poll"
        || (case.requires["workflow_type"] == "async_poll"
            && case.requires["protocol_scenario"]["expected"]["final_status"] == "OperationFailed");
    let accepted_negative_reason = match case.case_id.as_str() {
        "test-async-poll-final-operation-failure" => reason == Some(256),
        "test-async-unknown-correlation-rejected" => reason == Some(43),
        "test-neg-encrypt-preactive-key" => matches!(reason, Some(7 | 10)),
        "test-neg-destroy-active-without-revoke" => reason == Some(0x43),
        "test-crypto-decrypt-aes-256-gcm-invalid-tag" => reason == Some(0x0a),
        _ => false,
    };
    let (outcome, server) = if status == 1 && matches!(reason, Some(5 | 8)) {
        ("server_unsupported", "unsupported")
    } else if status == 1 && reason == Some(12) {
        ("policy_restricted", "policy_restricted")
    } else if (status == 0 && !expected_failure)
        || (status == 1 && expected_failure && accepted_negative_reason)
    {
        ("passed", "supported")
    } else {
        ("failed", "unknown")
    };
    let mut result = CaseResult::non_run(
        case,
        outcome,
        "typed response accepted; raw payload inspected without serialization".to_owned(),
    );
    result.library_correctness = "passed";
    result.server_compatibility = server;
    result.result_status_code = Some(status);
    result.result_reason_code = reason;
    result.result_status = Some(
        kmipkit::ResultStatus::from_raw(status)
            .known_name()
            .map_or_else(|| format!("0x{status:08x}"), str::to_owned),
    );
    result.result_reason = reason.map(|r| {
        kmipkit::ResultReason::from_raw(r)
            .known_name()
            .map_or_else(|| format!("0x{r:08x}"), str::to_owned)
    });
    result
}

#[cfg(test)]
mod tests {
    use super::{mark_query_payload_mismatch, observed_result};
    use crate::models::Case;

    #[test]
    fn query_payload_mismatch_keeps_success_status_as_provider_evidence() {
        let case: Case = serde_json::from_value(serde_json::json!({
            "case_id": "test-query-rng-parameters",
            "operation": "Query",
            "execution": {"mode": "server_exchange", "protocol_versions": ["2.0"], "mutation": "read_only"},
            "normative_refs": [],
            "requires": {"query_result_tag": "4325593"}
        })).expect("fixture case is valid");
        let mut result = observed_result(&case, 0, None);

        mark_query_payload_mismatch(&case, 0, &[], &mut result);

        assert_eq!(result.status, "failed");
        assert_eq!(result.library_correctness, "passed");
        assert_eq!(result.server_compatibility, "unknown");
        assert_eq!(result.result_status_code, Some(0));
        assert_eq!(result.result_status.as_deref(), Some("Success"));
    }
}
