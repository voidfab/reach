//! The shim's rules offline: the project tag and its salt, the per-request unreachable answer and its redial backoff
//! (a dialer that never reaches the gateway). The wire, the rollover and op 3 are proved in tests/mcp.rs.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

fn scratch(name: &str) -> PathBuf {
    crate::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("s{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn the_project_tag_is_a_keyed_hash_of_the_folder() {
    let salt = [7u8; 32];
    let tag = project_tag(&salt, Path::new("/work/vulpine"));
    assert_eq!(tag.len(), 11);
    assert!(tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_eq!(tag, project_tag(&salt, Path::new("/work/vulpine")));
    assert_ne!(tag, project_tag(&salt, Path::new("/work/other")));
    assert_ne!(
        tag,
        project_tag(&[8u8; 32], Path::new("/work/vulpine")),
        "another machine's salt, another tag"
    );
    // The hello's own shape check accepts it.
    let mut hello = Hello::new("claude-code");
    hello.project = Some(tag);
    let bytes = serde_json::to_vec(&hello).unwrap();
    assert!(crate::mcp::check_hello(&bytes, "claude-code").is_ok());
}

#[test]
fn the_salt_is_made_once_private_and_kept() {
    let dir = scratch("salt");
    let first = project_salt(&dir).unwrap();
    let path = dir.join(PROJECT_SALT_FILE);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(project_salt(&dir).unwrap(), first);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        project_salt(&dir).is_err(),
        "a salt others can read is refused"
    );
}

#[test]
fn requests_and_responses_are_told_apart_by_their_id() {
    let request = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call"}"#;
    let named = br#"{"jsonrpc":"2.0","id":"a-1","method":"server/discover"}"#;
    let note = br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#;
    let reply = br#"{"jsonrpc":"2.0","id":7,"result":{}}"#;
    assert_eq!(message_id(request, false).as_deref(), Some("7"));
    assert_eq!(message_id(named, false).as_deref(), Some("\"a-1\""));
    assert_eq!(message_id(note, false), None);
    assert_eq!(message_id(reply, false), None);
    assert_eq!(message_id(reply, true).as_deref(), Some("7"));
    assert_eq!(message_id(request, true), None);
    assert_eq!(message_id(b"not json", false), None);
}

/// A dialer for a gateway that cannot be reached.
struct Down {
    tries: usize,
}

impl Dialer for Down {
    fn open(
        &mut self,
        _resume: Option<String>,
    ) -> impl Future<Output = Result<Opened, McpError>> + Send {
        self.tries += 1;
        async { Err(McpError::Connect("unreachable".into())) }
    }
}

fn lines(output: &[u8]) -> Vec<serde_json::Value> {
    String::from_utf8(output.to_vec())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Each request is answered by the shim itself (-32000, reason unreachable, the request's own id and nothing else
/// of it); a notification gets nothing; nothing is queued. The first message dials; after a failure the next dial
/// waits for the backoff.
#[tokio::test]
async fn an_unreachable_gateway_answers_each_request_and_queues_nothing() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"secret":"words"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n\n",
        r#"{"jsonrpc":"2.0","id":"call-2","method":"tools/call","params":{"name":"vulpine_status"}}"#,
        "\n",
    );
    let timing = Timing {
        first: Duration::from_secs(3600),
        ..Timing::default()
    };
    let mut dialer = Down { tries: 0 };
    let mut output = Vec::new();
    let counts = run_shim(
        &mut dialer,
        std::io::Cursor::new(input.as_bytes().to_vec()),
        &mut output,
        timing,
    )
    .await
    .unwrap();
    let answers = lines(&output);
    assert_eq!(
        answers.len(),
        2,
        "one answer per request, none for the notification"
    );
    assert_eq!(answers[0]["id"], 1);
    assert_eq!(answers[1]["id"], "call-2");
    for answer in &answers {
        assert_eq!(answer["error"]["code"], UNREACHABLE);
        assert_eq!(answer["error"]["data"]["reason"], "unreachable");
        assert!(
            !answer.to_string().contains("words"),
            "nothing of the request but its id"
        );
    }
    assert_eq!(dialer.tries, 1, "the backoff holds the redial");
    assert_eq!((counts.answered, counts.up, counts.dials), (2, 0, 1));
}

/// With the backoff passed, each later message redials (and is still answered at once when that fails too).
#[tokio::test]
async fn a_passed_backoff_redials_on_the_next_message() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"a"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"b"}"#,
        "\n",
    );
    let timing = Timing {
        first: Duration::ZERO,
        cap: Duration::ZERO,
        ..Timing::default()
    };
    let mut dialer = Down { tries: 0 };
    let mut output = Vec::new();
    let counts = run_shim(
        &mut dialer,
        std::io::Cursor::new(input.as_bytes().to_vec()),
        &mut output,
        timing,
    )
    .await
    .unwrap();
    assert_eq!(dialer.tries, 2);
    assert_eq!(counts.answered, 2);
    let first = output.split(|b| *b == b'\n').next().unwrap();
    assert_eq!(first, own_answer("1", "unreachable").as_slice());
}
