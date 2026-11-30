import mmap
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
        self.recovered = []
        if self.max_file_size <= 0:
            raise ValueError("max_file_size must be greater than zero")
        if not os.path.isfile(self.image_path):
            raise FileNotFoundError(f"Evidence image not found: {self.image_path}")
        os.makedirs(self.output_dir, exist_ok=True)
        image_size = os.path.getsize(self.image_path)
        if image_size == 0:
            return self.recovered

        extensions = {"JPEG": "jpg", "PNG": "png", "PDF": "pdf", "ZIP": "zip"}
        with open(self.image_path, "rb") as image_file, mmap.mmap(
            image_file.fileno(), 0, access=mmap.ACCESS_READ
        ) as data:
            offset = 0
            while offset < image_size:
                matches = [
                    (position, file_type, header, footer)
                    for file_type, (header, footer) in SIGNATURES.items()
                    if (position := data.find(header, offset)) != -1
                ]
                if not matches:
                    break
                start, file_type, header, footer = min(matches, key=lambda match: match[0])
                search_end = min(start + self.max_file_size, image_size)
                if footer:
                    footer_position = data.find(footer, start + len(header), search_end)
                    if footer_position == -1:
                        offset = start + 1
                        continue
                    end = footer_position + len(footer)
                else:
                    next_header = data.find(header, start + len(header), search_end)
                    end = next_header if next_header != -1 else search_end

                file_data = data[start:end]
                digest = sha256_hash(file_data)
                base_name = f"{file_type}_{start}_{digest[:8]}"
                output_path = os.path.join(
                    self.output_dir, f"{base_name}.{extensions[file_type]}"
                )
                suffix = 1
                while True:
                    candidate = output_path
                    if suffix > 1:
                        candidate = os.path.join(
                            self.output_dir,
                            f"{base_name}_{suffix}.{extensions[file_type]}",
                        )
                    try:
                        with open(candidate, "xb") as recovered_file:
                            recovered_file.write(file_data)
                        output_path = candidate
                        break
                    except FileExistsError:
                        suffix += 1

                self.recovered.append(
                    {
                        "file_type": file_type,
                        "offset": start,
                        "size": len(file_data),
                        "path": output_path,
                        "sha256": digest,
                    }
                )
                offset = end
        return self.recovered