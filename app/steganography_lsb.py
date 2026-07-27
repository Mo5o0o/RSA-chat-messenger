from __future__ import annotations

import base64
from pathlib import Path
from typing import Union

from PIL import Image

_DELIM = b"===END_OF_SECRET_MESSAGE==="


PathLike = Union[str, Path]


def _bytes_to_bitstring(data: bytes) -> str:
    return "".join(f"{byte:08b}" for byte in data)


def _bitstring_to_bytes(bits: str) -> bytes:
    n = (len(bits) // 8) * 8
    out = bytearray()
    for i in range(0, n, 8):
        out.append(int(bits[i : i + 8], 2))
    return bytes(out)


def calculate_capacity_bytes(image: Image.Image) -> int:
    """
    Approx max bytes storable in an RGBA image using 1 bit per channel.
    4 bits/pixel => bytes = (pixels*4)/8.
    """
    width, height = image.size
    pixels = width * height
    return (pixels * 4) // 8


def hide_bytes_in_image(cover_image_path: PathLike, payload: bytes, output_image_path: PathLike) -> None:
    cover_image_path = Path(cover_image_path)
    output_image_path = Path(output_image_path)

    image = Image.open(cover_image_path).convert("RGBA")

    # Store as ASCII via base64 so extraction is robust (avoid binary decode issues)
    b64 = base64.b64encode(payload)
    data = b64 + _DELIM

    capacity = calculate_capacity_bytes(image)
    if len(data) > capacity:
        raise ValueError(
            f"Payload too large for image. Need {len(data)} bytes capacity, have {capacity} bytes."
        )

    bit_string = _bytes_to_bitstring(data)
    pixels = list(image.getdata())
    new_pixels = []
    bit_idx = 0

    for pixel in pixels:
        r, g, b, a = pixel[:4]

        if bit_idx < len(bit_string):
            r = (r & 0xFE) | int(bit_string[bit_idx])
            bit_idx += 1
        if bit_idx < len(bit_string):
            g = (g & 0xFE) | int(bit_string[bit_idx])
            bit_idx += 1
        if bit_idx < len(bit_string):
            b = (b & 0xFE) | int(bit_string[bit_idx])
            bit_idx += 1
        if bit_idx < len(bit_string):
            a = (a & 0xFE) | int(bit_string[bit_idx])
            bit_idx += 1

        new_pixels.append((r, g, b, a))

    stego = Image.new("RGBA", image.size)
    stego.putdata(new_pixels)
    stego.save(output_image_path, "PNG")


def extract_bytes_from_image(stego_image_path: PathLike) -> bytes:
    stego_image_path = Path(stego_image_path)

    image = Image.open(stego_image_path).convert("RGBA")
    pixels = list(image.getdata())

    bits = []
    for pixel in pixels:
        r, g, b, a = pixel[:4]
        bits.append(str(r & 1))
        bits.append(str(g & 1))
        bits.append(str(b & 1))
        bits.append(str(a & 1))

    raw = _bitstring_to_bytes("".join(bits))
    idx = raw.find(_DELIM)
    if idx == -1:
        raise ValueError("No hidden payload delimiter found in image.")

    b64 = raw[:idx]
    try:
        return base64.b64decode(b64, validate=True)
    except Exception as e:
        raise ValueError(f"Hidden payload is not valid base64: {e}") from e

