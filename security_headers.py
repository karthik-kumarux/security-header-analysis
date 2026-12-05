"""Streamlit entry point for a single-response security header check."""

import os

import streamlit as st

from network_security import (
    ALLOWLIST_ENV,
    DEMO_SCAN_LIMITER,
    DESTINATION_POLICY_ENV,
    DestinationError,
    DestinationPolicy,
    fetch_headers,
    parse_allowlist,
    parse_destination_policy,
)


HEADER_NAMES = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cache-Control",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
)
RECOGNIZED_VALUES = {
    "X-Content-Type-Options": {"nosniff"},
    "X-Frame-Options": {"deny", "sameorigin"},
}


def configured_value(name, default):
    try:
        return st.secrets[name]
    except (FileNotFoundError, KeyError):
        return os.environ.get(name, default)


def header_rows(headers):
    rows = []
    for name in HEADER_NAMES:
        value = headers.get(name.lower())
        expected = RECOGNIZED_VALUES.get(name)
        if value is None:
            observation = "Absent"
        elif not value.strip():
            observation = "Empty"
        elif expected and value.strip().lower() not in expected:
            observation = "Review value"
        else:
            observation = "Present"
        rows.append({"Header": name, "Observation": observation, "Value": value or ""})
    return rows


def main():
    st.set_page_config(page_title="Security Header Analyzer", page_icon="🔒")
    st.title("Security Header Analyzer")
    st.caption("Inspect the security headers returned by one HTTPS URL.")

    try:
        policy = parse_destination_policy(
            configured_value(DESTINATION_POLICY_ENV, DestinationPolicy.ALLOWLIST.value)
        )
        hosts = None
        if policy is DestinationPolicy.ALLOWLIST:
            hosts = parse_allowlist(configured_value(ALLOWLIST_ENV, ""))
            if not hosts:
                st.info("Scanning is unavailable until the app owner configures an approved hostname.")
                return
    except DestinationError as error:
        st.warning(str(error))
        return

    with st.form("header_check"):
        url = st.text_input("HTTPS URL", placeholder="https://your-site.example", max_chars=4096)
        submitted = st.form_submit_button("Check headers", type="primary")
    if not submitted:
        return
    if not url.strip():
        st.error("Enter an HTTPS URL to check.")
        return

    with st.spinner("Checking response headers…"):
        result = fetch_headers(
            url.strip(), destination_policy=policy, allowed_hosts=hosts, limiter=DEMO_SCAN_LIMITER
        )
    if result["error"]:
        st.error(result["error"])
        return

    status = result["status_code"]
    st.subheader(f"HTTP {status}")
    st.caption(f"Headers received in {result['response_time_ms']:.0f} ms.")
    if status in {301, 302, 303, 307, 308}:
        st.info("Showing the headers on the redirect response itself.")
    elif status >= 400:
        st.info("Showing the headers on the error response returned by the site.")

    st.dataframe(
        header_rows(result["headers"]),
        hide_index=True,
        column_config={"Value": st.column_config.TextColumn("Value")},
    )
    st.caption(
        "This view shows header presence and selected values for this response. "
        "Header requirements vary by site and response type."
    )


if __name__ == "__main__":
    main()
