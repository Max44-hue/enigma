"""Download verification across interruption and server metadata changes."""

import base64
import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock

from enigma.client.transfers import TransferIntegrityError, TransferManager, TransferTask


class TransferSecurityTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(directory.cleanup)
        self.destination = Path(directory.name) / "download.bin"
        self.manager = TransferManager.__new__(TransferManager)
        self.manager.closed = threading.Event()
        self.manager._update = Mock()
        self.task = TransferTask("task", "Download", "download.bin", 12,
                                 destination_path=self.destination, attachment_id=42)
        self.data = b"secret-bytes"

    def response(self, offset, end):
        return {"attachment_id": 42, "size": len(self.data), "offset": offset, "next_offset": end,
                "done": end == len(self.data), "sha256": hashlib.sha256(self.data).hexdigest(),
                "data": base64.b64encode(self.data[offset:end]).decode()}

    def test_partial_download_is_encrypted_and_resumes(self):
        api = Mock()
        api.request.side_effect = [self.response(0, 6), TimeoutError("network interrupted")]
        with self.assertRaises(TimeoutError):
            self.manager._download(api, self.task)
        self.assertFalse(self.destination.exists())
        self.assertNotIn(self.data[:6], self.task.partial_path.read_bytes())
        api.request.side_effect = [self.response(6, 12)]
        self.manager._download(api, self.task)
        self.assertEqual(api.request.call_args.kwargs["offset"], 6)
        self.assertEqual(self.destination.read_bytes(), self.data)

    def test_mismatched_offset_never_publishes_file(self):
        api = Mock()
        api.request.return_value = self.response(0, 12) | {"next_offset": 11}
        with self.assertRaises(TransferIntegrityError):
            self.manager._download(api, self.task)
        self.assertEqual(self.task.partial_path.stat().st_size, 0)
        self.assertFalse(self.destination.exists())


    def test_forward_resumes_and_revalidates_source_without_plaintext_files(self):
        source = Mock()
        source.channel = object()
        source.request.side_effect = [self.response(0, 6), self.response(6, 12), {}]
        upload = Mock()
        upload.request.side_effect = [{"received": 6}, {"received": 12}, {"id": 3}]
        self.task.direction = "Forward"
        self.task.upload_started = True
        self.task.upload_id = "forward-upload-id"
        self.manager._connect = Mock(return_value=source)

        self.manager._forward(upload, self.task)

        self.manager._connect.assert_called_once_with(self.task, "download")
        calls = upload.request.call_args_list
        self.assertEqual([call.args[0] for call in calls],
                         ["resume_file_upload", "upload_file_chunk", "finish_file_upload"])
        self.assertEqual(calls[1].kwargs["offset"], 6)
        self.assertEqual(base64.b64decode(calls[1].kwargs["data"]), self.data[6:])
        self.assertEqual(calls[2].kwargs["sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertFalse(self.destination.exists())
        source.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
