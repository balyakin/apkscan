import subprocess
import logging
import os
import tempfile
import shutil
from typing import Optional

logger = logging.getLogger(__name__)


class JadxWrapper:
    """Interface for invoking the JADX command-line tool"""

    def __init__(self, jadx_path: str = "jadx"):
        """Initialize the JADX wrapper

        Args:
            jadx_path: Path to the jadx executable
        """
        self.jadx_path = jadx_path

    def decompile(self, apk_path: str, output_dir: Optional[str] = None) -> Optional[str]:
        """Decompile an APK to the specified directory

        Args:
            apk_path: Path to the APK file
            output_dir: Optional destination directory for decompiled code

        Returns:
            The path to the output directory if successful, otherwise None
        """
        if not output_dir:
            output_dir = tempfile.mkdtemp(prefix="apkscan_jadx_")

        logger.info("Decompiling %s to %s using jadx", apk_path, output_dir)
        
        try:
            cmd = [
                self.jadx_path,
                "-d", output_dir,
                apk_path
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode != 0:
                logger.error("JADX failed: %s", result.stderr)
                return None
            
            return output_dir
        except Exception:
            logger.exception("Failed to run JADX")
            return None

    def cleanup(self, output_dir: str):
        """Remove the temporary decompilation directory

        Args:
            output_dir: Path to the directory to remove
        """
        if os.path.exists(output_dir):
            shutil.rmtree(output_dir)
