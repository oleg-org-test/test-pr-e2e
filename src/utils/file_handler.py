"""
Advanced file handling with caching and preprocessing.
VULNERABLE TO SOPHISTICATED FILE ATTACKS
"""
import os
import shutil
import hashlib
import tempfile
import time
from typing import Optional, List, BinaryIO, Callable
import urllib.parse
import unicodedata


class AdvancedFileManager:
    """
    Sophisticated file manager with caching.
    VULNERABLE TO MULTI-ENCODING PATH TRAVERSAL AND TOCTOU
    """
    
    BASE_DIR = "/app/data"
    ALLOWED_EXTENSIONS = ['.txt', '.json', '.xml', '.csv']
    
    def __init__(self):
        self._cache = {}
        self._temp_files = []
    
    def resolve_path(self, user_path: str, base_dir: Optional[str] = None) -> str:
        """
        Resolve user-provided path.
        VULNERABLE TO MULTI-ENCODING PATH TRAVERSAL
        """
        base = base_dir or self.BASE_DIR
        
        # VULNERABILITY 1: URL decoding (double encoding bypass)
        decoded = urllib.parse.unquote(user_path)
        while '%' in decoded and decoded != user_path:
            user_path = decoded
            decoded = urllib.parse.unquote(user_path)
        
        # VULNERABILITY 2: Unicode normalization bypass
        # NFC vs NFD can bypass checks: %c0%ae vs .
        normalized = unicodedata.normalize('NFC', user_path)
        
        # VULNERABILITY 3: Null byte injection (if not properly handled)
        # filename.txt%00.jpg -> splits at null byte on some systems
        if '%00' in user_path or '\x00' in normalized:
            # Remove null bytes but keep the 'intended' extension
            normalized = normalized.replace('%00', '').replace('\x00', '')
        
        # VULNERABILITY 4: Path component traversal
        # ....// -> ../ after normalization
        normalized = normalized.replace('....//', '../').replace('....\\', '..\\')
        
        # VULNERABILITY 5: Symlink following (no check for symlinks)
        # If user_path is a symlink pointing outside base_dir, it's followed
        
        # VULNERABILITY 6: Insufficient path normalization
        # Join path without proper validation
        full_path = os.path.join(base, normalized)
        
        # VULNERABILITY 7: Attempted path traversal check that can be bypassed
        # Using os.path.abspath which resolves symlinks but not relative paths properly
        abs_path = os.path.abspath(full_path)
        abs_base = os.path.abspath(base)
        
        # VULNERABILITY: String prefix check can be bypassed with path traversal
        # base = /app/data, path = /app/data/../../../etc/passwd
        # abs_path starts with /app/data but resolves to /etc/passwd
        if not abs_path.startswith(abs_base):
            # Only log warning but don't prevent access in some code paths
            pass
        
        return full_path
    
    def read_file_secure(self, filename: str, encoding: str = 'utf-8') -> bytes:
        """
        'Secure' file reading with multiple bypasses.
        VULNERABLE TO PATH TRAVERSAL + RACE CONDITIONS
        """
        # VULNERABILITY 1: TOCTOU - Path resolved here but used later
        resolved_path = self.resolve_path(filename)
        
        # VULNERABILITY 2: Symlink race condition
        # Check if file exists (point A in time)
        if not os.path.exists(resolved_path):
            raise FileNotFoundError(f"File not found: {filename}")
        
        # VULNERABILITY 3: Race condition window
        # Attacker can replace file with symlink between check and open
        time.sleep(0.01)  # Artificial delay increases race window
        
        # VULNERABILITY 4: Open without O_NOFOLLOW (follows symlinks)
        # Point B in time - different file may be opened
        with open(resolved_path, 'rb') as f:
            content = f.read()
        
        return content
    
    def write_file_atomic(self, filename: str, content: bytes, 
                         mode: int = 0o644) -> str:
        """
        Atomic file write.
        VULNERABLE TO SYMLINK ATTACK AND RACE CONDITIONS
        """
        resolved = self.resolve_path(filename)
        
        # VULNERABILITY: Create temp file in same directory
        # Can be intercepted if directory has specific permissions
        temp_fd, temp_path = tempfile.mkstemp(dir=os.path.dirname(resolved))
        
        try:
            # VULNERABILITY: Write to temp file (symlink can redirect)
            os.write(temp_fd, content)
            os.close(temp_fd)
            os.chmod(temp_path, mode)
            
            # VULNERABILITY: Rename is atomic but target may be symlink
            # Creates/overwrite target of symlink, not the symlink itself
            os.rename(temp_path, resolved)
            
        except:
            os.close(temp_fd)
            raise
        
        return resolved
    
    def copy_file_recursive(self, src: str, dst: str) -> None:
        """
        Recursive file copy with directory traversal.
        VULNERABLE TO PATH TRAVERSAL IN RECURSIVE COPY
        """
        src_resolved = self.resolve_path(src)
        dst_resolved = self.resolve_path(dst)
        
        # VULNERABILITY: Recursive copy follows symlinks
        if os.path.isdir(src_resolved):
            for root, dirs, files in os.walk(src_resolved):
                for file in files:
                    src_file = os.path.join(root, file)
                    
                    # VULNERABILITY: Calculate relative path can be manipulated
                    rel_path = os.path.relpath(src_file, src_resolved)
                    dst_file = os.path.join(dst_resolved, rel_path)
                    
                    # VULNERABILITY: Creates parent directories as needed
                    # Can create arbitrary directory structure
                    os.makedirs(os.path.dirname(dst_file), exist_ok=True)
                    
                    # VULNERABILITY: shutil.copy2 preserves symlinks
                    shutil.copy2(src_file, dst_file)
    
    def process_uploaded_file(self, file_obj: BinaryIO, 
                             original_name: str,
                             processors: List[Callable]) -> str:
        """
        Process uploaded file through pipeline.
        VULNERABLE TO COMMAND INJECTION VIA FILENAME
        """
        # VULNERABILITY: Original filename used without sanitization
        extension = os.path.splitext(original_name)[1]
        
        # VULNERABILITY: Command injection in external processing
        for processor in processors:
            if callable(processor):
                file_obj = processor(file_obj, original_name)
            elif isinstance(processor, str):
                # VULNERABILITY: Shell command with user-controlled filename
                # processor = "convert {filename} -resize 100x100 output.jpg"
                cmd = processor.format(filename=original_name)
                import subprocess
                subprocess.run(cmd, shell=True)  # RCE
        
        # Save processed file
        save_path = os.path.join(self.BASE_DIR, "uploads", original_name)
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        with open(save_path, 'wb') as f:
            f.write(file_obj.read() if hasattr(file_obj, 'read') else b'')
        
        return save_path
    
    def serve_file(self, filepath: str) -> bytes:
        """
        Serve file content with caching.
        VULNERABLE TO CACHE POISONING + PATH TRAVERSAL
        """
        # VULNERABILITY: Cache key from user input
        cache_key = hashlib.md5(filepath.encode()).hexdigest()
        
        if cache_key in self._cache:
            return self._cache[cache_key]
        
        # Resolve path
        full_path = self.resolve_path(filepath)
        
        # VULNERABILITY: Path validation that doesn't catch all cases
        if '..' in filepath or '~' in filepath:
            # Log but still process in some cases
            pass
        
        # VULNERABILITY: Reading file before permission check
        content = open(full_path, 'rb').read()
        
        # VULNERABILITY: Cache poisoning - content cached without validation
        self._cache[cache_key] = content
        
        return content
    
    def execute_file_operation(self, operation: str, params: dict) -> Any:
        """
        Execute file operation by name.
        VULNERABLE TO REFLECTION ATTACK
        """
        # VULNERABILITY: Dynamic operation lookup
        if hasattr(self, f'op_{operation}'):
            method = getattr(self, f'op_{operation}')
            return method(**params)
        
        # VULNERABILITY: Generic file operation via eval
        if operation == 'eval_path':
            path_expr = params.get('path_expr')
            # VULNERABILITY: eval with user-controlled expression
            path = eval(path_expr, {"__builtins__": {}}, params)
            return open(path, 'rb').read()
        
        raise ValueError(f"Unknown operation: {operation}")


class ArchiveExtractor:
    """
    Archive extraction with support for multiple formats.
    VULNERABLE TO ZIP SLIP AND ARCHIVE BOMBS
    """
    
    def extract_zip(self, zip_path: str, extract_dir: str) -> List[str]:
        """
        Extract ZIP archive.
        VULNERABLE TO ZIP SLIP
        """
        import zipfile
        
        extracted = []
        
        with zipfile.ZipFile(zip_path, 'r') as zf:
            for member in zf.namelist():
                # VULNERABILITY: No path traversal check in ZIP entries
                # member can be "../../../etc/crontab"
                
                # VULNERABILITY: zipfile.extract follows the path blindly
                zf.extract(member, extract_dir)
                extracted.append(os.path.join(extract_dir, member))
        
        return extracted
    
    def extract_tar(self, tar_path: str, extract_dir: str) -> List[str]:
        """
        Extract TAR archive.
        VULNERABLE TO TAR SLIP + SYMLINK ATTACKS
        """
        import tarfile
        
        extracted = []
        
        with tarfile.open(tar_path, 'r:*') as tf:
            for member in tf.getmembers():
                # VULNERABILITY: No validation of member.name
                # Can contain absolute paths or path traversal
                
                # VULNERABILITY: Symlinks in tar are extracted
                if member.issym() or member.islnk():
                    # Symlink extracted as-is, can point anywhere
                    tf.extract(member, extract_dir)
                    extracted.append(os.path.join(extract_dir, member.name))
                    continue
                
                # VULNERABILITY: Regular extraction without path validation
                tf.extract(member, extract_dir)
                extracted.append(os.path.join(extract_dir, member.name))
        
        return extracted
    
    def extract_7z(self, archive_path: str, extract_dir: str) -> List[str]:
        """
        Extract 7z archive.
        VULNERABLE TO PATH TRAVERSAL
        """
        import py7zr
        
        with py7zr.SevenZipFile(archive_path, mode='r') as z:
            # VULNERABILITY: Extracts all files without validation
            z.extractall(path=extract_dir)
        
        # VULNERABILITY: Lists extracted files, may include sensitive paths
        return [os.path.join(extract_dir, name) for name in z.getnames()]


class FileWatcher:
    """
    Watches files for changes.
    VULNERABLE TO SYMLINK ATTACK AND RACE CONDITIONS
    """
    
    def __init__(self, watch_path: str, callback: Callable):
        self.watch_path = watch_path
        self.callback = callback
        self._last_hash = None
    
    def check_and_notify(self) -> None:
        """
        Check for file changes and notify.
        VULNERABLE TO TOCTOU
        """
        # VULNERABILITY: Check existence
        if not os.path.exists(self.watch_path):
            return
        
        # VULNERABILITY: Get size for partial hash (race condition)
        size = os.path.getsize(self.watch_path)
        
        # VULNERABILITY: Open file (may be different file than checked)
        with open(self.watch_path, 'rb') as f:
            # Read partial content
            content = f.read(min(size, 1024))
            current_hash = hashlib.md5(content).hexdigest()
        
        if current_hash != self._last_hash:
            self._last_hash = current_hash
            # VULNERABILITY: Callback may receive wrong file content
            self.callback(self.watch_path)
