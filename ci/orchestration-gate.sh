#!/usr/bin/env bash
# Bounded local regression gate. No browser, production service, or scale fixtures.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${CRAWLX_TEST_DATABASE_URL:?set a disposable PostgreSQL test database URL}"

# Several PostgreSQL tests return early when their environment is absent. Require
# the URL above and count exact passes so a renamed or ignored case cannot go green.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
run() {
    local package=$1 target=$2
    shift 2
    local selector=(--test "$target")
    if [[ $target == lib ]]; then selector=(--lib); fi
    cargo test --locked -p "$package" "${selector[@]}" -- --exact --color never "$@" | tee "$log"
    if ! grep -Fq "test result: ok. $# passed; 0 failed; 0 ignored;" "$log"; then
        echo "$package/$target: expected $# passing cases, none ignored" >&2
        exit 1
    fi
}

run crawlx-storage pg \
    exact_frontier_claim_is_exclusive_and_leaves_other_rows_untouched \
    exact_frontier_claim_refuses_ineligible_rows_foreign_runs_and_non_live_runs
run crawlx-storage orchestration_frontier \
    postgres_request_frontier_contract \
    postgres_strategies_survive_restart_and_backfill_without_changing_priorities_or_fences \
    request_reservations_survive_retry_and_do_not_extend_elapsed_deadline \
    expiry_cannot_be_renewed_completed_or_used_to_append_children \
    recrawl_allocates_delayed_generations_without_reopening_terminal_rows
run crawlx-fetch lib \
    governor::tests::adaptive_429_wave_coalesces_and_retry_after_is_never_shortened \
    governor::tests::adaptive_quiet_window_resets_the_next_wave_to_two_seconds \
    governor::tests::admission_failure_is_closed_and_releases_capacity_at_each_boundary
run crawlx-storage dataset \
    postgres_transactional_append_cas_fencing_retry_isolation_and_physical_ack \
    postgres_expired_rows_retire_and_physically_erase_even_with_expired_operational_config \
    postgres_restart_after_commit_and_after_send_preserves_items_and_batch_identity
run crawlx-worker lib \
    delivery::tests::real_registry_drain_retries_after_local_send_receipt_crash_without_losing_accepted_item \
    delivery::tests::secret_registered_while_article_waits_for_cpu_refuses_dataset_and_feed_publication \
    delivery::feed_policy::tests::crash_after_source_seal_without_outbox_recovers_original_failure_reason_once \
    delivery::feed_policy::tests::finalizer_claim_is_exclusive_fenced_and_ends_with_finalization
run crawlx-api api_dataset \
    native_dataset_keysets_artifact_links_and_kv_etags_enforce_scopes_and_tenant
run crawlx-bench privacy_canary \
    exact_scrape_prompt_bytes_are_private_in_every_retention_mode_without_browser \
    provider_status_and_parse_errors_never_expose_echoes_in_debug_or_source_chain \
    provider_request_build_errors_hide_credential_urls_and_bearer_values
