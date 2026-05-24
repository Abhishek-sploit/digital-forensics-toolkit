import os
from .utils import sha256_hash

# Signature definitions (magic bytes)
SIGNATURES = {
    "JPEG": (b'\xFF\xD8\xFF', b'\xFF\xD9'),
    "PNG": (b'\x89PNG\r\n\x1a\n', b'\x00\x00\x00\x00IEND\xAE\x42\x60\x82'),
    "PDF": (b'%PDF-', b'%%EOF'),
    "ZIP": (b'\x50\x4B\x03\x04', None),
}


class DeletedFileAnalyzer:
    def __init__(self, image_path: str, output_dir: str = "recovered_files", max_file_size: int = 50_000_000):
        self.image_path = image_path
        self.output_dir = output_dir
        self.max_file_size = max_file_size
        self.recovered = []

    def carve(self) -> list:
        os.makedirs(self.output_dir, exist_ok=True)
        with open(self.image_path, 'rb') as f:
            data = f.read()  # In production, use memory mapping for large images

        offset = 0
        while offset < len(data):
            found = False
            for ftype, (header, footer) in SIGNATURES.items():
                hlen = len(header)
                if data[offset:offset + hlen] == header:
                    # Found header, look for footer or next header
                    end_offset = offset + hlen
                    if footer:
                        foot_pos = data.find(footer, end_offset)
                        if foot_pos != -1:
                            end_offset = foot_pos + len(footer)
                        else:
                            offset += 1
                            found = True
                            break
                    else:
                        # For ZIP (no reliable footer), look for next ZIP header or limit
                        next_header = data.find(SIGNATURES["ZIP"][0], end_offset)
                        if next_header != -1:
                            end_offset = next_header
                        else:
                            end_offset = min(offset + self.max_file_size, len(data))

                    file_data = data[offset:end_offset]
                    if len(file_data) <= self.max_file_size:
                        fname = f"{ftype}_{offset}_{sha256_hash(file_data)[:8]}"
                        ext = {"JPEG": "jpg", "PNG": "png", "PDF": "pdf", "ZIP": "zip"}.get(ftype, "bin")
                        out_path = os.path.join(self.output_dir, f"{fname}.{ext}")
                        with open(out_path, 'wb') as out:
                            out.write(file_data)
                        self.recovered.append({
                            "file_type": ftype,
                            "offset": offset,
                            "size": len(file_data),
                            "path": out_path,
                            "sha256": sha256_hash(file_data)
                        })
                        offset = end_offset
                        found = True
                    break
            if not found:
                offset += 1
        return self.recovered