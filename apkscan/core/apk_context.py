import logging
from typing import List, Dict, Set, Optional, Any

from androguard.misc import AnalyzeAPK
from androguard.core.apk import APK
from androguard.core.analysis.analysis import Analysis
from apkInspector.axml import parse_apk_for_manifest

from apkscan.config import ScanConfig
from apkscan.core.jadx import JadxWrapper

logger = logging.getLogger(__name__)


class ApkContext:
    """Loads and caches APK data for analysis"""

    def __init__(self, apk_path: str, config: ScanConfig):
        """Initialize the APK context

        Args:
            apk_path: Path to the APK file
            config: Scan configuration settings
        """
        self.apk_path = apk_path
        self.config = config
        self._apk: Optional[APK] = None
        self._dalvik: List[Any] = []
        self._analysis: Optional[Analysis] = None
        self._manifest: Optional[Dict[str, Any]] = None
        self._manifest_xml: Optional[str] = None
        self._files_in_apk: Optional[List[str]] = None
        self._dex_strings: Optional[Set[str]] = None
        self._jadx_output_dir: Optional[str] = None

    def _ensure_analyzed(self):
        """Ensure the APK has been analyzed by Androguard"""
        if self._analysis is None:
            logger.info("Analyzing APK: %s", self.apk_path)
            self._apk, self._dalvik, self._analysis = AnalyzeAPK(self.apk_path)

    @property
    def apk(self) -> APK:
        """The Androguard APK object"""
        self._ensure_analyzed()
        return self._apk

    @property
    def dex_analysis(self) -> Analysis:
        """The Androguard Analysis object containing DEX information"""
        self._ensure_analyzed()
        return self._analysis

    @property
    def manifest(self) -> Dict[str, Any]:
        """The parsed application manifest as a dictionary"""
        if self._manifest is None:
            self._manifest = parse_apk_for_manifest(self.apk_path, raw=False, lite=True)
        return self._manifest

    @property
    def manifest_xml(self) -> str:
        """The raw XML content of the application manifest"""
        if self._manifest_xml is None:
            self._manifest_xml = parse_apk_for_manifest(self.apk_path, raw=False)
        return self._manifest_xml

    @property
    def package_name(self) -> str:
        """The application package name"""
        return self.manifest.get("package", "")

    @property
    def version_name(self) -> str:
        """The application version name"""
        return self.manifest.get("versionName", "")

    @property
    def version_code(self) -> int:
        """The application version code"""
        vc = self.manifest.get("versionCode", 0)
        try:
            return int(vc)
        except (ValueError, TypeError):
            return 0

    @property
    def min_sdk(self) -> int:
        """The minimum supported Android SDK version"""
        sdk = self.manifest.get("minSdkVersion", 0)
        try:
            return int(sdk)
        except (ValueError, TypeError):
            return 0

    @property
    def target_sdk(self) -> int:
        """The target Android SDK version"""
        sdk = self.manifest.get("targetSdkVersion", 0)
        try:
            return int(sdk)
        except (ValueError, TypeError):
            return 0

    @property
    def activities(self) -> List[Dict[str, Any]]:
        """List of all activities declared in the manifest"""
        return self.apk.get_activities()

    @property
    def services(self) -> List[Dict[str, Any]]:
        """List of all services declared in the manifest"""
        return self.apk.get_services()

    @property
    def receivers(self) -> List[Dict[str, Any]]:
        """List of all broadcast receivers declared in the manifest"""
        return self.apk.get_receivers()

    @property
    def providers(self) -> List[Dict[str, Any]]:
        """List of all content providers declared in the manifest"""
        return self.apk.get_providers()

    @property
    def permissions(self) -> List[str]:
        """List of all requested permissions"""
        return self.apk.get_permissions()

    @property
    def dex_strings(self) -> Set[str]:
        """Unique set of all strings found in DEX files"""
        if self._dex_strings is None:
            self._ensure_analyzed()
            self._dex_strings = set()
            for string_analysis in self.dex_analysis.get_strings():
                self._dex_strings.add(string_analysis.get_value())
        return self._dex_strings

    @property
    def files_in_apk(self) -> List[str]:
        """List of all file paths within the APK"""
        if self._files_in_apk is None:
            self._files_in_apk = self.apk.get_files()
        return self._files_in_apk

    @property
    def network_security_config(self) -> Optional[Dict[str, Any]]:
        """Parsed network security configuration"""
        return None

    @property
    def jadx_output_dir(self) -> Optional[str]:
        """Path to the JADX decompiled source directory"""
        if not self.config.enable_jadx:
            return None

        if self._jadx_output_dir is None:
            jadx = JadxWrapper(self.config.jadx_path)
            self._jadx_output_dir = jadx.decompile(self.apk_path)

        return self._jadx_output_dir
