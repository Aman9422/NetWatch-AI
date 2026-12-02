"""Application configuration for NetWatch AI."""

from functools import lru_cache
from urllib.parse import urlparse

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

#: The inference runtimes this application knows how to talk to (M23.3).
#:
#: One entry today. The vocabulary exists so an unsupported provider is refused at
#: startup with a named field rather than failing on the first request, and so a
#: second local runtime can be added here without the service or the API changing.
SUPPORTED_LLM_PROVIDERS: tuple[str, ...] = ("ollama",)

#: The largest prompt M23 will ever accept, in characters.
#:
#: A hard ceiling rather than a default: the value is validated against it at
#: startup, so an operator cannot configure a prompt size that would let one
#: request occupy the model for minutes. At roughly 4 characters per token this is
#: ~2,000 tokens of prompt, which with a 4,096-token context leaves room for the
#: reply (M23.7).
MAX_LLM_PROMPT_CHARS = 8000

#: The largest reply M23 will ever ask for, in tokens.
#:
#: Measured on the reference machine at ~56 tokens/second, so 512 tokens is
#: ~9 seconds of generation — which combined with a ~9 second cold model load is
#: what makes the documented 60-second budget sufficient rather than arbitrary.
MAX_LLM_OUTPUT_TOKENS = 2048

#: Character budget for the trusted instruction block of an analyst prompt (M24).
#:
#: Split deliberately rather than left as one total: the instructions are the part
#: that must not be crowded out by a verbose alert, and the evidence is the part
#: that must be truncated when the two compete. Naming both makes the priority a
#: constant rather than an accident of assembly order.
ANALYST_SYSTEM_PROMPT_MAX_CHARS = 2500

#: Character budget for the untrusted evidence payload of an analyst prompt (M24).
#:
#: Everything the collector serialises for the model, including the JSON envelope
#: and its metadata. Together with :data:`ANALYST_SYSTEM_PROMPT_MAX_CHARS` this
#: leaves roughly 500 characters of an 8000-character prompt for separators and
#: framing, which is what keeps the total inside ``llm_max_prompt_chars`` by
#: construction rather than by hoping the evidence happens to be small.
ANALYST_EVIDENCE_MAX_CHARS = 5000


class Settings(BaseSettings):
    """Application settings loaded from environment variables.

    Values are read from the environment and an optional ``.env`` file.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "NetWatch AI"
    app_version: str = "0.1.0"
    app_env: str = "development"

    # Backend server
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    # CORS (M15.3)
    # The origins a browser may call this API from. Local development serves the
    # frontend from a Vite dev server, and the two ports below are the ones this
    # project actually uses: 5173 as `docs/08_Deployment_Guide.md` documents, and
    # 8443 as `frontend/vite.config.ts` defaults to. The backend previously named
    # only 5173, so a browser on the configuration's own default port was refused
    # before the application could read a single response — a mismatch that the
    # test suites never see, because they are not browsers and have no origin.
    # `localhost` and `127.0.0.1` are separate entries because a browser treats
    # them as distinct origins.
    cors_allow_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8443",
        "http://127.0.0.1:8443",
    ]

    # Database
    database_url: str = "sqlite:///./netwatch.db"

    # Capture
    default_capture_interface: str = ""

    # Device discovery (M8)
    # Seconds after a device's last sighting before it becomes "inactive" (M8.9).
    device_inactivity_threshold_seconds: float = 120.0
    # Seconds after a device's last sighting before cleanup may remove it (M8.14).
    device_retention_seconds: float = 3600.0
    # Hard cap on tracked devices, so spoofed addresses cannot exhaust memory.
    device_max_tracked: int = 4096

    # Packet persistence (M7)
    # Master switch for persisting normalized packet metadata to SQLite. When
    # disabled the persistence layer accepts nothing and performs no writes.
    packet_persistence_enabled: bool = True
    # Number of buffered packets that triggers a database write (M7.6).
    packet_batch_size: int = 500
    # Seconds a non-empty buffer may wait before it is flushed anyway (M7.6).
    packet_flush_interval_seconds: float = 2.0
    # Hard cap on buffered, not-yet-persisted packets. The buffer is bounded so
    # a slow database can never grow memory without limit (M7.9).
    packet_queue_max: int = 10000
    # Days a packet row is kept before retention cleanup may delete it (M7.13).
    packet_retention_days: int = 30

    # Connection tracking (M9)
    # Master switch for the connection-tracking consumer of the pipeline. When
    # disabled the capture pipeline stops grouping packets into conversations,
    # while the read-only connection API keeps working (M9.20).
    connection_tracking_enabled: bool = True
    # Seconds a TCP connection may stay idle before it is retired (M9.15).
    connection_tcp_timeout_seconds: float = 300.0
    # Seconds a UDP conversation may stay idle before it is retired (M9.15).
    connection_udp_timeout_seconds: float = 60.0
    # Seconds an ICMP conversation may stay idle before it is retired (M9.15).
    connection_icmp_timeout_seconds: float = 30.0
    # Hard cap on active connections, so a flow flood cannot exhaust memory.
    connection_max_tracked: int = 8192
    # Cap on retired connections retained for reporting (M9.16).
    connection_max_historical: int = 1024
    # Period of the background idle sweep in seconds (M9.15).
    connection_cleanup_interval_seconds: float = 5.0
    # Master switch for writing aggregated connections to SQLite (M9.17).
    connection_persistence_enabled: bool = True
    # Cap on connection rows written per persistence pass (M9.17).
    connection_persistence_max_per_pass: int = 500

    # Detection (M10)
    # Master switch for the detection consumer of the pipeline. When disabled
    # the capture path stops evaluating rules, while the read-only findings API
    # keeps working (M10.21).
    detection_enabled: bool = True
    # Hard cap on the findings the engine retains for querying (M10.22).
    detection_max_findings: int = 1000
    # Hard cap on the subjects one detector tracks at once, so a spoofed flood
    # cannot exhaust memory (M10.19).
    detection_max_state_keys: int = 4096
    # Cap on the distinct values tracked per subject within one window (M10.19).
    detection_max_values_per_key: int = 4096

    # Port scan detector (M10.8). A finding requires more than
    # ``port_scan_unique_port_threshold`` distinct destination ports from one
    # source inside the window; when SYN evidence exists, the SYN share of that
    # source's traffic must also reach ``port_scan_syn_ratio_threshold``.
    port_scan_time_window_seconds: float = 10.0
    port_scan_unique_port_threshold: int = 20
    port_scan_syn_ratio_threshold: float = 0.5

    # SYN flood detector (M10.9): SYN packets per second aimed at one
    # destination, averaged over the window.
    syn_flood_time_window_seconds: float = 5.0
    syn_flood_rate_threshold: float = 200.0

    # ICMP flood detector (M10.10): ICMP packets per second aimed at one
    # destination, averaged over the window.
    icmp_flood_time_window_seconds: float = 5.0
    icmp_flood_rate_threshold: float = 100.0

    # Internal scan detector (M10.11): distinct internal destinations contacted
    # by one source inside the window.
    internal_scan_time_window_seconds: float = 10.0
    internal_scan_unique_destination_threshold: int = 15

    # High bandwidth detector (M10.12): observed bytes per second over the M6
    # one-second rate window.
    high_bandwidth_time_window_seconds: float = 5.0
    high_bandwidth_bytes_per_second_threshold: float = 1_000_000.0

    # Alerts (M11)
    # Master switch for the alert consumer of the pipeline. When disabled the
    # capture path stops turning findings into alerts, while the read-only alert
    # API keeps working against the alerts already stored (M11.24).
    alerts_enabled: bool = True
    # Seconds a repeated observation is folded into an existing alert instead of
    # raising a new one (M11.9/M11.10). Bounded: see
    # ``app.alerts.dedup.MAX_DEDUP_WINDOW_SECONDS``.
    alert_dedup_window_seconds: float = 300.0
    # Hard cap on the evidence records one alert may carry (M11.12), so a flood
    # cannot turn a single alert into thousands of rows.
    alert_max_evidence_per_alert: int = 64
    # Whether packet evidence is resolved at all. Packet resolution is the only
    # evidence lookup that touches a table which grows without bound, so it has
    # its own switch (M11.13).
    alert_packet_evidence_enabled: bool = True
    # Most packet references attached to one alert, and how far either side of
    # the observation to look for them (M11.13).
    alert_packet_evidence_max_packets: int = 5
    alert_packet_evidence_window_seconds: float = 5.0
    # Most conversation references attached to one alert (M11.14).
    alert_connection_evidence_max: int = 5
    # Default and maximum page size for alert listings (M11.18), so a response
    # stays bounded however many alerts have accumulated.
    alert_default_page_size: int = 100
    alert_max_page_size: int = 1000

    # Correlation (M12)
    # Master switch for the correlation consumer of the pipeline. When disabled
    # the capture path stops grouping alerts into correlated incidents, while the
    # read-only correlation API keeps working against the incidents already held
    # (M12.25).
    correlation_enabled: bool = True
    # Seconds two events may be apart and still be considered for correlation
    # (M12.5). Bounded: see
    # ``app.correlation.window.MAX_CORRELATION_WINDOW_SECONDS``.
    correlation_window_seconds: float = 900.0
    # Seconds within which two related events count as *time-proximal*, which
    # strengthens an existing relationship but never creates one on its own
    # (M12.6).
    correlation_proximity_seconds: float = 300.0
    # Lowest correlation confidence at which an event joins an existing incident
    # (M12.7). Below it the event starts its own incident instead.
    correlation_min_confidence: float = 0.5
    # Lowest strength a single correlation relationship must reach on its own to
    # be accepted as an *anchor*. Time proximity and rule identity alone are
    # deliberately below this, so events are never merged merely because they
    # occurred close together (M12.4).
    correlation_min_anchor_strength: float = 0.55
    # Hard cap on the incidents held in runtime state, so a busy or spoofed
    # network cannot grow correlation memory without limit (M12.22).
    correlation_max_incidents: int = 1024
    # Seconds an incident may stay untouched before expiration may drop it
    # (M12.22). Bounded runtime state, not a security record.
    correlation_retention_seconds: float = 3600.0
    # Hard caps on an incident's membership lists, so one incident cannot
    # accumulate an unbounded set of related references (M12.22).
    correlation_max_related_alerts: int = 64
    correlation_max_correlation_reasons: int = 16
    # Whether an incident's risk score is written onto its member alerts through
    # the existing ``alerts.risk_score`` column (M12.24). No new table or column
    # is introduced: M11 left that column at 0 precisely because M12 owns it.
    correlation_risk_persistence_enabled: bool = True
    # Default and maximum page size for incident listings (M12.26), so a response
    # stays bounded however many incidents are held.
    correlation_default_page_size: int = 100
    correlation_max_page_size: int = 500

    # Risk scoring (M12)
    # Whether a future ML subsystem's contribution may be added to a risk score.
    # M12 ships no ML subsystem, so the default is False and the ML contribution
    # is pinned to 0 — the scoring model reserves the slot without inventing a
    # signal (M12.18).
    risk_ml_contribution_enabled: bool = False
    # Number of *additional* related alerts (beyond the first) that earns the
    # full volume share of the correlation term (M12.17). A lone alert earns no
    # correlation contribution at all, so the model reaches its maximum at
    # ``risk_max_volume_alerts + 1`` grouped alerts — the point at which the
    # documented contribution maxima add up to exactly 100.
    risk_max_volume_alerts: int = 5
    # Highest number of historical occurrences that contributes the full
    # historical term, so history stays bounded context and never dominates
    # (M12.20).
    risk_max_historical_occurrences: int = 5
    # Seconds over which the recency share of the context term decays to zero
    # (M12.15).
    risk_recency_seconds: float = 3600.0

    # WebSockets (M14)
    # Master switch for the real-time transport. When disabled the four
    # endpoints still exist and still answer the keepalive, but no event is
    # published, so the cost of the layer is zero rather than merely small
    # (M14.33). The REST API is unaffected either way (M14.1).
    websockets_enabled: bool = True
    # Hard cap on simultaneously connected WebSocket clients, so a connection
    # flood is refused instead of absorbed (M14.22).
    websocket_max_connections: int = 32
    # Hard cap per channel, so one channel's clients cannot crowd the others
    # out of the process-wide budget (M14.5).
    websocket_max_connections_per_channel: int = 16
    # Seconds a single socket write may take before the client is treated as
    # dead and removed. Bounds the lifetime of a stalled client (M14.14).
    websocket_send_timeout_seconds: float = 5.0
    # Seconds between server keepalives on each channel. Deliberately measured
    # in tens of seconds: one message per client per interval, not per second
    # (M14.24).
    websocket_heartbeat_interval_seconds: float = 20.0
    # Largest encoded event that may be queued for a client, in bytes. An
    # oversized event is refused rather than sent (M14.22/M14.26).
    websocket_max_event_bytes: int = 16384
    # Largest client message accepted, in bytes. Anything larger is refused
    # before it is parsed (M14.22).
    websocket_max_client_message_bytes: int = 512
    # How many invalid client messages one connection may send before it is
    # disconnected, so a garbage flood cannot consume the server (M14.23).
    websocket_max_invalid_messages: int = 5
    # How often the dashboard event is sampled (M14.9). The tick is the rate
    # limit for that channel: a dashboard wants a steady refresh rather than an
    # event per counter movement.
    websocket_dashboard_interval_seconds: float = 1.0
    # Per-connection outbound queue sizes (M14.15). Each is a hard cap: a full
    # queue drops its oldest entry rather than growing. Alerts get the largest
    # budget because they are the security-relevant stream, and the dashboard
    # the smallest because a stale dashboard sample is the most disposable.
    websocket_dashboard_queue_size: int = 32
    websocket_alert_queue_size: int = 512
    websocket_system_queue_size: int = 128
    # Packet streaming (M14.16). ``packet_ws_enabled`` gates the packet channel
    # specifically, so an operator can keep the other three channels live while
    # removing the one high-frequency stream from the hot path.
    packet_ws_enabled: bool = True
    # Ceiling on packet events broadcast per second, applied to the channel
    # rather than to one connection, so adding subscribers does not multiply
    # the work (M14.16).
    packet_ws_max_events_per_second: float = 200.0
    # Outbound queue size for a packet subscriber (M14.16).
    packet_ws_queue_size: int = 256

    # Reporting (M17)
    # Directory generated report artifacts are written to. A relative value is
    # resolved against the process working directory, which is what the default
    # ``sqlite:///./netwatch.db`` already assumes; a deployment points it at a
    # mounted volume by setting one variable. The directory is created on first
    # use, never at import, and it is excluded from version control because a
    # report is a generated artifact rather than source (M17.9).
    report_storage_dir: str = "reports"
    # Most rows any one report table carries. Reuses the analytics layer's own
    # group cap (M16.2) rather than inventing a second ceiling, so a report cannot
    # become a dump of the packet table (M17.13).
    report_max_table_rows: int = 100

    # Report artifact retention (M19.5).
    # Days a generated report's metadata row *and* its file are kept before
    # retention may remove them. **0 disables it, and 0 is the default.** A report
    # is something an operator asked for, so M19 does not delete one nobody asked
    # it to delete: automatic report cleanup happens only when this is set to a
    # positive number. Rows and files are removed together, never one without the
    # other, so the metadata can never claim a file that is gone (M19.9).
    report_retention_days: int = 0
    # Most reports one cleanup pass may remove. A backlog is drained over several
    # passes rather than in one unbounded pass, so a cleanup is always bounded and
    # never holds a write transaction open for an unbounded time (M19.5).
    report_retention_max_per_run: int = 500

    # Retention sweep (M19.5).
    # Seconds between automatic retention passes. **This is what makes a
    # configured retention window actually take effect**: before M19 nothing ever
    # called either cleanup service, so ``packet_retention_days`` was readable but
    # unenforced, and a retention policy that never runs protects nothing. Both
    # the packet window and the report window are applied by the same sweep.
    # ``0`` disables the sweep, which leaves both policies unenforced and is the
    # honest way to say "manage this by hand". The default is hourly: a window
    # measured in days does not need to be checked more often, and one pass is a
    # single indexed delete. The first pass runs one interval *after* startup, so
    # starting the application never deletes anything by surprise.
    retention_sweep_interval_seconds: float = 3600.0

    # Behavioral baselines (M21)
    # Master switch for the behavioural baseline consumer of the pipeline. When
    # disabled the capture path stops learning from packets, while the read-only
    # baseline API keeps serving the profiles already persisted (M21.9).
    baseline_enabled: bool = True
    # Length of one aggregation window in seconds (M21.5). The default of 60 means
    # "one behavioural sample per device per minute": long enough that a sample
    # describes behaviour rather than a single burst, short enough that a device
    # which appears for one minute still produces a sample.
    baseline_window_seconds: float = 60.0
    # Seconds between flushes of the in-memory aggregation (M21.5). A closed
    # window is written on the next pass, so this is the worst-case delay between
    # a window ending and its row existing. Deliberately shorter than the window
    # itself, so a pass always has something to write.
    baseline_flush_interval_seconds: float = 5.0
    # Hard cap on the number of devices whose current window is held in memory
    # (M21.5). A flood of spoofed addresses therefore evicts the stalest device's
    # partial window instead of growing memory without bound.
    baseline_max_tracked_devices: int = 4096
    # Hard cap on the distinct peers and destination ports tracked inside one
    # in-memory window (M21.5). A peer or port flood cannot exhaust memory, and a
    # window that reaches the cap records that it did rather than reporting a
    # count it never measured.
    baseline_max_peers_per_window: int = 1024
    baseline_max_ports_per_window: int = 1024
    # Hard cap on the conversation keys one device remembers for the
    # "new connection" feature (M21.5), so the memory that feature costs is
    # bounded per device.
    baseline_max_connection_keys: int = 4096
    # Most windows written in one transaction (M21.5). A backlog is drained over
    # several passes rather than in one unbounded write.
    baseline_max_windows_per_flush: int = 500
    # Learning thresholds, counted in persisted observation windows (M21.7).
    # Below ``provisional`` the profile is still ``learning``; between the two it
    # is ``provisional``; at or above ``established`` it is a mature profile. The
    # defaults are 5 and 30 minutes of observed behaviour at the default window
    # length. They are sample counts, never elapsed time, so a device that was
    # silent for an hour and produced two windows is still learning.
    baseline_provisional_min_samples: int = 5
    baseline_established_min_samples: int = 30
    # Most recent windows the statistical profile is calculated over (M21.6).
    # This is what keeps a baseline a summary of *recent* behaviour rather than an
    # average of everything ever seen, and it bounds the work one recomputation
    # does regardless of how much history was retained.
    baseline_statistics_max_windows: int = 1440
    # Days an observation window is kept before retention may delete it (M21.8).
    # A profile itself is not deleted by retention: it describes an identity, and
    # deleting it would lose the fact that this device was ever observed.
    baseline_retention_days: int = 7
    # Most windows one retention pass may delete, so a backlog is drained over
    # several passes instead of holding one long write transaction open.
    baseline_retention_max_per_run: int = 5000
    # Default and maximum page size for baseline listings (M21.10), so a response
    # stays bounded however many devices have been observed.
    baseline_default_page_size: int = 100
    baseline_max_page_size: int = 500

    # ML anomaly detection (M22)
    # Master switch for the M22 consumer of the pipeline. When disabled no
    # completed window is ever evaluated, while the read-only anomaly API keeps
    # serving whatever was already persisted — exactly how the M21 switch behaves.
    anomaly_detection_enabled: bool = True
    # Isolation Forest parameters (M22.4). Starting defaults, not a claim of
    # accuracy: they are configurable precisely because they were never tuned
    # against labelled production traffic, which this project does not have.
    anomaly_model_n_estimators: int = 100
    anomaly_model_contamination: float = 0.02
    anomaly_model_random_state: int = 42
    # Bounded historical training set (M22.5). The minimum is deliberately
    # *above* M21's own `established` threshold of 30 windows: a device whose
    # baseline is established has enough history for a statistical profile, not
    # necessarily enough for a model, and M22 requires its own minimum.
    anomaly_model_min_training_windows: int = 100
    anomaly_model_max_training_windows: int = 1440
    # New usable windows that must accumulate before a ready model is retrained
    # (M22.7). Zero would retrain on every window, which the milestone forbids.
    anomaly_model_refresh_interval: int = 30
    # A feature is used only when at least this share of the training windows
    # carried a usable value (M22.6). `new_connections` is genuinely NULL for
    # windows where the tracker could not measure it, so a feature missing more
    # often than this is excluded rather than imputed into fiction.
    anomaly_feature_min_availability: float = 0.8
    # Hard cap on the models held in memory (M22.7), so a flood of spoofed device
    # identities cannot grow the cache without bound.
    anomaly_model_cache_size: int = 64
    # Anomaly evaluation records older than this are deleted by the M19 sweep
    # (M22.10). Model metadata is *not* deleted: it describes a device's model,
    # and removing it would lose the fact that a model was ever trained.
    anomaly_retention_days: int = 30
    anomaly_retention_max_per_run: int = 5000
    # Most completed windows the evaluation queue holds before the oldest is
    # dropped (M22.8/M22.14). Bounded so a slow model cannot grow memory, and
    # dropping the oldest evaluation is the least harmful loss.
    anomaly_evaluation_queue_size: int = 1024
    # Most completed windows one evaluation pass processes, so a backlog drains
    # over several passes rather than inside one long transaction.
    anomaly_max_windows_per_pass: int = 25
    # Default and maximum page size for anomaly listings (M22.12).
    anomaly_default_page_size: int = 100
    anomaly_max_page_size: int = 500

    # Investigations (M26)
    # Default and maximum page size for investigation listings. Bounded for the
    # same reason every other collection is (M13.24): a client must not be able to
    # ask for every investigation ever created in one response.
    investigation_default_page_size: int = 50
    investigation_max_page_size: int = 500
    # Longest operator-written note the API accepts, in characters. Bounded
    # before persistence so a single paste cannot turn one note into an unbounded
    # row; the model's own context budget never sees this text (M26 §10).
    investigation_note_max_chars: int = 20000
    # Most links one investigation may carry. A cap rather than a total: an
    # investigation with a thousand links is a bulk import, not an operator's
    # reading list, and an uncapped link table makes every detail read unbounded.
    investigation_max_links: int = 500
    # Largest serialised analysis snapshot the API will store, in characters.
    #
    # Sized against measured payloads: M25's live run returned a 674-token reply
    # over a 6390-character prompt, and the whole ``AiSequenceData`` payload with
    # its events came to roughly 20-25 kB of JSON. 256 kB leaves an order of
    # magnitude of headroom for a larger sequence while still refusing a runaway
    # payload — and refusing is the behaviour (M26 §6): an oversized snapshot is
    # an error rather than a silently truncated record presented as complete.
    investigation_snapshot_max_chars: int = 262144

    # Local LLM integration (M23)
    # Master switch for the M23 infrastructure. **Disabled by default**, because a
    # local model costs several gigabytes of RAM and minutes of an operator's
    # attention: enabling it is a deliberate act, never a side effect of upgrading.
    #
    # ``llm_enabled`` is the authoritative switch for this runtime. The database
    # row named ``ai_enabled`` that ``/api/v1/settings`` exposes is a *different*,
    # older switch which this milestone does not read — see
    # ``docs/27_M23_Local_LLM_Integration.md`` §5. Two similarly-named switches
    # exist on purpose and neither silently controls the other.
    llm_enabled: bool = False
    # Which inference runtime to use. A closed vocabulary: an unsupported value is
    # refused at startup rather than at the first request (M23.4).
    llm_provider: str = "ollama"
    # Where that runtime's HTTP API listens. Loopback by default and deliberately
    # not overridable per request: a client cannot point this application at an
    # arbitrary host (M23.10).
    llm_base_url: str = "http://127.0.0.1:11434"
    # The model an operator has installed and chosen. Blank means "not selected",
    # which is a valid configuration while ``llm_enabled`` is false and a startup
    # error once it is true — the service cannot guess which model to run, and
    # picking one for the operator is exactly the automatic selection M23 forbids.
    llm_model: str = ""
    # Seconds a single generation may take. 60 is sized against measured
    # behaviour rather than guessed: ~9 s to load a 3B model into 4 GB of VRAM and
    # ~9 s to emit 512 tokens at ~56 tokens/second, leaving generous headroom on
    # the reference machine (M23.7).
    llm_timeout_seconds: float = 60.0
    # Seconds a *health* probe may take. Distinct from the above and much shorter,
    # because an unreachable host does not refuse a connection — it hangs until the
    # timeout expires. Measured: a closed port produced ``URLError: timed out``
    # rather than a refusal, so a status check using the generation budget would
    # block for a minute to answer a question worth three seconds (M23.7).
    llm_health_timeout_seconds: float = 3.0
    # Most generations that may run at once. One is right for a 4 GB card: a second
    # concurrent request would either evict the first model or queue behind it, and
    # M23 refuses rather than queues (M23.7).
    llm_max_concurrent_requests: int = 1
    # Hardest ceiling on a prompt, in characters. Bounded by
    # :data:`MAX_LLM_PROMPT_CHARS` at startup, so an operator can lower it but
    # cannot raise it past the documented maximum (M23.7).
    #
    # Raised from 4000 in M24 to sit *at* the ceiling rather than half of it. The
    # analyst prompt has three parts that each need room — the trusted
    # instructions, the untrusted evidence payload and the framing between them —
    # and an 8000-character total is what makes a 2500-character instruction block
    # and a 5000-character evidence block fit together. A prompt that overflows is
    # still refused by :meth:`app.ai.service.AiService.generate`, so this is a
    # budget rather than a licence to send anything.
    llm_max_prompt_chars: int = 8000
    # Hardest ceiling on the reply, in tokens. Bounded by
    # :data:`MAX_LLM_OUTPUT_TOKENS` for the same reason: this is what stops one
    # request occupying the model for minutes.
    #
    # Raised from 512 in M24, and from 1024 in M25.
    #
    # M24's raise is what made the single-alert analyst feasible at all: that
    # response carries nine sections and a list of verified observations, and at
    # 512 tokens it was cut off mid-JSON. 1024 was sized for that response.
    #
    # M25 asks for more - a ten-section sequence analysis *including a structured
    # timeline of up to 24 entries*, each with an event reference and a statement.
    # At 1024 the timeline alone can exhaust the budget and the remainder is
    # truncated, so the raise to 2048 is what makes M25's response shape
    # producible rather than merely probable. It sits at the 2048 ceiling and well
    # inside the raised 8192-token context.
    llm_max_output_tokens: int = 2048
    # The context window requested from the runtime. Pinned rather than inherited:
    # the reference model advertises a 131,072-token context, and a runtime left to
    # its own default would size the KV cache from that - which is how a 2 GB model
    # comes to exceed 4 GB of VRAM. Pinned at both values below for that reason.
    #
    # 4096 (M23) kept the resident footprint at the measured ~2.35 GB and was
    # sufficient for a prompt of up to 8000 characters (roughly 2000 tokens) plus a
    # 1024-token reply.
    #
    # **Raised to 8192 in M25, and the cost is stated rather than glossed over.** A
    # sequence prompt of up to 8000 characters plus a 2048-token structured reply
    # needs well over 4000 tokens in total, which leaves no headroom at 4096. The
    # consequence is that the KV cache roughly doubles: an operator running the
    # documented 3B model at this value should expect roughly **3.0-3.3 GB**
    # resident rather than the ~2.35 GB M23 measured, which is tight on a 4 GB
    # card. An operator on constrained hardware can lower this back to 4096 and
    # keep the single-alert analyst (M24) fully functional: sequence analysis then
    # refuses an oversized prompt with a controlled 400, because the prompt bound
    # is enforced before generation rather than discovered during it.
    llm_num_ctx: int = 8192
    # How long the runtime is asked to keep the model resident after a request.
    # Pinned for the same reason: with the model using ~2.35 GB of 4 GB, residency
    # is a decision this application makes, not a runtime default that changes
    # between versions. A short window keeps the second test fast without holding
    # the card indefinitely (M23.8).
    llm_keep_alive: str = "5m"

    @model_validator(mode="after")
    def _validate_investigation_configuration(self) -> "Settings":
        """Refuse an unusable investigation configuration at startup (M26 §6).

        Each of the five values bounds something that would otherwise be
        unbounded: a page, a note, a link count or a stored snapshot. A
        configuration that disables one of those bounds is a mistake worth
        naming at startup rather than discovering when a request arrives.

        Raises:
            ValueError: If a page size is not positive, the default exceeds the
                maximum, or a text/limit bound is not positive.
        """
        if self.investigation_default_page_size < 1:
            raise ValueError("investigation_default_page_size must be at least 1")
        if self.investigation_max_page_size < 1:
            raise ValueError("investigation_max_page_size must be at least 1")
        if self.investigation_default_page_size > self.investigation_max_page_size:
            raise ValueError(
                "investigation_default_page_size must not exceed "
                "investigation_max_page_size"
            )
        if self.investigation_note_max_chars < 1:
            raise ValueError("investigation_note_max_chars must be at least 1")
        if self.investigation_max_links < 1:
            raise ValueError("investigation_max_links must be at least 1")
        if self.investigation_snapshot_max_chars < 1:
            raise ValueError(
                "investigation_snapshot_max_chars must be at least 1"
            )
        return self

    @model_validator(mode="after")
    def _validate_llm_configuration(self) -> "Settings":
        """Refuse an unusable LLM configuration at startup (M23.4).

        **Shape only — never reachability.** An unreachable Ollama must not stop
        NetWatch AI from starting, because capture, detection, alerting and every
        existing API work without it (M23.4/M23.6). Whether the runtime is actually
        listening is asked lazily, by ``/api/v1/ai/status`` and by a generation
        request, and answered as a state rather than as a crash.

        Raises:
            ValueError: If the provider is unsupported, the base URL is not an
                http(s) URL with a host, a timeout is not positive, a limit is not
                positive or exceeds its documented ceiling, or LLM functionality is
                enabled with no model selected.
        """
        provider = self.llm_provider.strip().lower()
        if provider not in SUPPORTED_LLM_PROVIDERS:
            raise ValueError(
                f"llm_provider {self.llm_provider!r} is not supported; "
                f"choose one of: {', '.join(SUPPORTED_LLM_PROVIDERS)}"
            )
        parsed = urlparse(self.llm_base_url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(
                f"llm_base_url {self.llm_base_url!r} must be an absolute http(s) "
                "URL with a host, e.g. http://127.0.0.1:11434"
            )
        if self.llm_timeout_seconds <= 0:
            raise ValueError("llm_timeout_seconds must be greater than zero")
        if self.llm_health_timeout_seconds <= 0:
            raise ValueError("llm_health_timeout_seconds must be greater than zero")
        if self.llm_health_timeout_seconds >= self.llm_timeout_seconds:
            # A probe that may outlast a generation is not a probe. This is a
            # configuration mistake worth naming rather than a preference.
            raise ValueError(
                "llm_health_timeout_seconds must be shorter than "
                "llm_timeout_seconds"
            )
        if self.llm_max_concurrent_requests < 1:
            raise ValueError("llm_max_concurrent_requests must be at least 1")
        if not 1 <= self.llm_max_prompt_chars <= MAX_LLM_PROMPT_CHARS:
            raise ValueError(
                f"llm_max_prompt_chars must be between 1 and "
                f"{MAX_LLM_PROMPT_CHARS}"
            )
        if not 1 <= self.llm_max_output_tokens <= MAX_LLM_OUTPUT_TOKENS:
            raise ValueError(
                f"llm_max_output_tokens must be between 1 and "
                f"{MAX_LLM_OUTPUT_TOKENS}"
            )
        if self.llm_max_output_tokens >= self.llm_num_ctx:
            # The reply has to fit in the context alongside the prompt; a budget
            # that consumes the whole window leaves nothing to read it in.
            raise ValueError(
                "llm_max_output_tokens must be smaller than llm_num_ctx"
            )
        if self.llm_num_ctx < 512:
            raise ValueError("llm_num_ctx must be at least 512")
        if self.llm_enabled and not self.llm_model.strip():
            raise ValueError(
                "llm_model must be set when llm_enabled is true — install a model "
                "with `ollama pull` and name it here; M23 never selects or "
                "downloads one automatically"
            )
        # Normalised in place so every consumer reads the same spelling.
        self.llm_provider = provider
        self.llm_base_url = self.llm_base_url.strip().rstrip("/")
        self.llm_model = self.llm_model.strip()
        return self


@lru_cache
def get_settings() -> Settings:
    """Return a cached ``Settings`` instance."""
    return Settings()


settings = get_settings()
