from xml.etree import ElementTree

from apkscan.analysis.reachability import ReachabilityAnalyzer
from apkscan.models import Confidence, EvidenceNode, Finding, ScanResult, Severity
from apkscan.reporters.html_reporter import HtmlReporter
from apkscan.reporters.sarif_reporter import SarifReporter
from apkscan.rules.cleartext import CleartextTrafficRule
from apkscan.rules.exported import ExportedNoProtectionRule
from apkscan.rules.webview_ssl import UnsafeSslErrorRule


class FakeCleartextApk:
    """Fake APK object for cleartext rule tests"""

    def __init__(self):
        self.files = {
            "res/xml/network_security_config.xml": b"<network-security-config />",
        }

    def get_element(self, tag_name: str, attribute: str):
        """Return application-level attributes"""
        mapping = {
            ("application", "usesCleartextTraffic"): None,
            ("application", "networkSecurityConfig"): "@xml/network_security_config",
        }
        return mapping.get((tag_name, attribute))

    def get_file(self, path: str):
        """Return file content from fake APK"""
        return self.files.get(path)


class FakeCleartextContext:
    """Fake context for cleartext rule tests"""

    def __init__(self):
        self.apk = FakeCleartextApk()
        self.target_sdk = 27


class FakeExportedApk:
    """Fake APK object for exported receiver tests"""

    def get_element(self, component_type: str, attribute: str, name: str):
        """Return component attributes"""
        mapping = {
            ("receiver", "exported", "com.example.SyncReceiver"): None,
            ("receiver", "permission", "com.example.SyncReceiver"): None,
        }
        return mapping.get((component_type, attribute, name))

    def get_intent_filters(self, component_type: str, name: str):
        """Return fake intent filters"""
        if component_type == "receiver" and name == "com.example.SyncReceiver":
            return {"android.intent.action.BOOT_COMPLETED": []}
        return {}

    def get_android_manifest_xml(self):
        """Return manifest XML tree"""
        return ElementTree.fromstring(
            """
            <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
              <application>
                <receiver
                    android:name="com.example.SyncReceiver"
                    android:permission="com.example.permission.SYNC">
                  <intent-filter android:priority="100">
                    <action android:name="android.intent.action.BOOT_COMPLETED" />
                  </intent-filter>
                </receiver>
              </application>
            </manifest>
            """
        )


class FakeExportedContext:
    """Fake context for exported rule tests"""

    def __init__(self):
        self.apk = FakeExportedApk()
        self.target_sdk = 30
        self.package_name = "com.example"
        self.activities = []
        self.services = []
        self.receivers = ["com.example.SyncReceiver"]
        self.providers = []


class FakeMethodAnalysis:
    """Fake MethodAnalysis object for reachability tests"""

    def __init__(self, access_flags: str, callers):
        self._access_flags = access_flags
        self._callers = callers

    def get_access_flags_string(self) -> str:
        """Return fake access flags"""
        return self._access_flags

    def get_xref_from(self):
        """Return fake callers"""
        return self._callers


class FakeDx:
    """Fake analysis object for reachability tests"""

    def __init__(self, method_analysis: FakeMethodAnalysis):
        self.method_analysis = method_analysis

    def get_method_analysis_by_name(self, class_name: str, method_name: str, descriptor: str):
        """Return fake method analysis"""
        if class_name == "Lcom/example/Foo;" and method_name == "bar" and descriptor == "()V":
            return self.method_analysis
        return None

    def get_strings(self):
        """Return empty string list"""
        return []


def get_scan_result(apk_path: str) -> ScanResult:
    """Build scan result for reporter tests"""
    return ScanResult(
        apk_path=apk_path,
        package_name="com.example",
        version_name="1.0.0",
        version_code=1,
        min_sdk=21,
        target_sdk=33,
        findings=[
            Finding(
                rule_id="debuggable_enabled",
                title="Debuggable mode enabled",
                description="Debuggable is enabled",
                severity=Severity.CRITICAL,
                confidence=Confidence.TENTATIVE,
                evidence=[
                    EvidenceNode(
                        node_type="manifest",
                        location="//application[@debuggable='true']",
                        detail="android:debuggable is set to true"
                    )
                ],
                remediation="Disable debuggable in release build",
                masvs_id="MASVS-RESILIENCE-2",
                cwe_id="CWE-489"
            )
        ],
        scan_duration_seconds=1.0,
        rules_executed=8,
        apkscan_version="0.1.0"
    )


def test_cleartext_does_not_report_default_when_network_security_config_exists():
    """Skip default cleartext finding when networkSecurityConfig exists"""
    # ARRANGE
    rule = CleartextTrafficRule()
    ctx = FakeCleartextContext()

    # ACT
    findings = rule.run(ctx)

    # ASSERT
    assert findings == []


def test_exported_receiver_with_priority_and_custom_permission_is_skipped():
    """Do not report protected exported receiver"""
    # ARRANGE
    rule = ExportedNoProtectionRule()
    ctx = FakeExportedContext()

    # ACT
    findings = rule.run(ctx)

    # ASSERT
    assert findings == []


def test_reachability_marks_firm_only_for_public_app_method():
    """Return FIRM path only for public app methods"""
    # ARRANGE
    analyzer = ReachabilityAnalyzer.__new__(ReachabilityAnalyzer)
    analyzer.dx = FakeDx(FakeMethodAnalysis("public", []))
    analyzer._entry_points_methods = set()
    analyzer._entry_points_classes = set()
    analyzer.MAX_DEPTH = 10
    analyzer.MAX_NODES = 5000

    # ACT
    path, confirmed = analyzer._trace_back_method("Lcom/example/Foo;->bar()V")

    # ASSERT
    assert path == ["Lcom/example/Foo;->bar()V"]
    assert confirmed is False


def test_reachability_does_not_mark_private_method_as_firm():
    """Do not return FIRM path for private methods"""
    # ARRANGE
    analyzer = ReachabilityAnalyzer.__new__(ReachabilityAnalyzer)
    analyzer.dx = FakeDx(FakeMethodAnalysis("private", []))
    analyzer._entry_points_methods = set()
    analyzer._entry_points_classes = set()
    analyzer.MAX_DEPTH = 10
    analyzer.MAX_NODES = 5000

    # ACT
    path, confirmed = analyzer._trace_back_method("Lcom/example/Foo;->bar()V")

    # ASSERT
    assert path is None
    assert confirmed is False


def test_webview_ssl_debug_guard_detection_is_method_scoped():
    """Only method-local debug guard should reduce severity"""
    # ARRANGE
    rule = UnsafeSslErrorRule()
    guarded_code = """
    class MyClient extends WebViewClient {
        void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            if (BuildConfig.DEBUG) {
                handler.proceed();
            }
        }
    }
    """
    unrelated_code = """
    class MyClient extends WebViewClient {
        void otherMethod() {
            if (BuildConfig.DEBUG) {
                log("debug");
            }
        }
        void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            handler.proceed();
        }
    }
    """

    # ACT
    guarded = rule._is_debug_guarded_proceed(guarded_code)
    unrelated = rule._is_debug_guarded_proceed(unrelated_code)

    # ASSERT
    assert guarded is True
    assert unrelated is False


def test_html_reporter_writes_auto_generated_file(tmp_path):
    """Write HTML report to auto-generated file when output path is missing"""
    # ARRANGE
    apk_path = tmp_path / "sample.apk"
    apk_path.write_text("apk", encoding="utf-8")
    reporter = HtmlReporter()
    result = get_scan_result(str(apk_path))

    # ACT
    reporter.render(result)

    # ASSERT
    assert (tmp_path / "sample.html").exists()


def test_sarif_reporter_writes_auto_generated_file(tmp_path):
    """Write SARIF report to auto-generated file when output path is missing"""
    # ARRANGE
    apk_path = tmp_path / "sample.apk"
    apk_path.write_text("apk", encoding="utf-8")
    reporter = SarifReporter()
    result = get_scan_result(str(apk_path))

    # ACT
    reporter.render(result)

    # ASSERT
    assert (tmp_path / "sample.sarif").exists()
