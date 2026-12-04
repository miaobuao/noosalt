import test from "node:test";
import assert from "node:assert/strict";
import {
  StreamingMediaError,
  attachStreamingMedia,
  bufferedAheadSeconds,
  buildImageTransformCss,
  buildMp4TrackMime,
  classifyFileCategory,
  classifyImageAspect,
  computeBubbleImageBox,
  computeRgbaHistogram,
  computeViewerZoomPlan,
  createSlideUrlCache,
  extensionForImageMime,
  extractMotionPhotoVideo,
  formatAspectRatioLabel,
  formatMediaBytes,
  formatShutterSpeed,
  getAudioMimeType,
  getFileFormatLabel,
  getImageMimeType,
  isAudioFileName,
  isImageFileName,
  isInlinePreviewableFile,
  isMotionPhotoBytes,
  isTimeBuffered,
  isVideoFileName,
  looksTextualBytes,
  nextBackdropMode,
  parseExifFromBytes,
  parseImageDimensionsFromBytes,
  resolveMediaSpec,
  sanitizeImageMeta,
  selectMp4Tracks,
  sniffStreamContainer,
  suggestMotionVideoFileName,
} from "../src/index.ts";

function makePngHeader(width, height) {
  const buf = new Uint8Array(24);
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  buf.set([0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52], 8);
  const view = new DataView(buf.buffer);
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  return buf;
}

function makeGifHeader(width, height) {
  const buf = new Uint8Array(10);
  buf.set([0x47, 0x49, 0x46, 0x38, 0x39, 0x61], 0);
  const view = new DataView(buf.buffer);
  view.setUint16(6, width, true);
  view.setUint16(8, height, true);
  return buf;
}

function makeJpegWithSof0(width, height, exifOrientation = null, xmpXml = null) {
  const parts = [[0xff, 0xd8]];
  if (exifOrientation !== null) {
    const app1 = new Uint8Array(2 + 2 + 6 + 8 + 2 + 12 + 4);
    const dv = new DataView(app1.buffer);
    app1[0] = 0xff;
    app1[1] = 0xe1;
    dv.setUint16(2, app1.length - 2, false);
    app1.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 4);
    app1.set([0x49, 0x49], 10);
    dv.setUint16(12, 0x002a, true);
    dv.setUint32(14, 8, true);
    dv.setUint16(18, 1, true);
    dv.setUint16(20, 0x0112, true);
    dv.setUint16(22, 3, true);
    dv.setUint32(24, 1, true);
    dv.setUint16(28, exifOrientation, true);
    parts.push(Array.from(app1));
  }
  if (xmpXml) {
    const payload = new TextEncoder().encode(`http://ns.adobe.com/xap/1.0/\0${xmpXml}`);
    const seg = new Uint8Array(4 + payload.length);
    const dv = new DataView(seg.buffer);
    seg[0] = 0xff;
    seg[1] = 0xe1;
    dv.setUint16(2, payload.length + 2, false);
    seg.set(payload, 4);
    parts.push(Array.from(seg));
  }
  const sof = new Uint8Array(11);
  const dv = new DataView(sof.buffer);
  sof[0] = 0xff;
  sof[1] = 0xc0;
  dv.setUint16(2, 9, false);
  sof[4] = 8;
  dv.setUint16(5, height, false);
  dv.setUint16(7, width, false);
  sof[9] = 3;
  parts.push(Array.from(sof));
  parts.push([0xff, 0xd9]);
  return new Uint8Array(parts.flat());
}

function makeWebpVp8x(width, height) {
  const buf = new Uint8Array(30);
  buf.set([0x52, 0x49, 0x46, 0x46], 0);
  buf.set([0x57, 0x45, 0x42, 0x50], 8);
  buf.set([0x56, 0x50, 0x38, 0x58], 12);
  const wMinus1 = width - 1;
  const hMinus1 = height - 1;
  buf[24] = wMinus1 & 0xff;
  buf[25] = (wMinus1 >> 8) & 0xff;
  buf[26] = (wMinus1 >> 16) & 0xff;
  buf[27] = hMinus1 & 0xff;
  buf[28] = (hMinus1 >> 8) & 0xff;
  buf[29] = (hMinus1 >> 16) & 0xff;
  return buf;
}

function makeMinimalMp4(brand = "isom") {
  // ftyp (20 bytes) + mdat (24 bytes) + moov (32 bytes) = 76 bytes
  const out = new Uint8Array(76);
  const dv = new DataView(out.buffer);
  // ftyp box
  dv.setUint32(0, 20, false);
  out.set([0x66, 0x74, 0x79, 0x70], 4);
  for (let i = 0; i < 4; i++) out[8 + i] = brand.charCodeAt(i);
  // mdat box
  dv.setUint32(20, 24, false);
  out.set([0x6d, 0x64, 0x61, 0x74], 24);
  // moov box
  dv.setUint32(44, 32, false);
  out.set([0x6d, 0x6f, 0x6f, 0x76], 48);
  return out;
}

function concatBytes(...chunks) {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

test("file categories, media spec, MIME detection, and human format labels", () => {
  assert.equal(isImageFileName("photo.PNG"), true);
  assert.equal(isImageFileName("diagram.svg"), true);
  assert.equal(isImageFileName("voice.wav"), false);
  assert.equal(isVideoFileName("clip.mp4"), true);
  assert.equal(getImageMimeType("pic.jpeg"), "image/jpeg");
  assert.equal(extensionForImageMime("image/webp; charset=binary"), ".webp");

  assert.deepEqual(resolveMediaSpec("photo.PNG"), { kind: "image", mime: "image/png" });
  assert.deepEqual(resolveMediaSpec("clip.mp4"), { kind: "video", mime: "video/mp4" });
  assert.deepEqual(resolveMediaSpec("unknown", "image/webp; charset=binary"), {
    kind: "image",
    mime: "image/webp",
  });
  assert.equal(resolveMediaSpec("archive.zip").kind, "unsupported");

  assert.equal(classifyFileCategory("main.rs"), "code");
  assert.equal(classifyFileCategory("README.md"), "markdown");
  assert.equal(classifyFileCategory("report.pdf"), "pdf");
  assert.equal(classifyFileCategory("bundle.tar.gz"), "archive");
  assert.equal(classifyFileCategory("spec.docx"), "document");
  assert.equal(getFileFormatLabel("main.rs"), "Rust");
  assert.equal(getFileFormatLabel("archive.zip"), "ZIP");
  assert.equal(getFileFormatLabel("notes.md"), "Markdown");

  assert.equal(isInlinePreviewableFile("photo.png"), true);
  assert.equal(isInlinePreviewableFile("main.rs"), true);
  assert.equal(isInlinePreviewableFile("clip.mp4"), true);
  assert.equal(isInlinePreviewableFile("archive.zip"), false);
  assert.equal(looksTextualBytes(new TextEncoder().encode("hello\nworld"), "unknown"), true);
  assert.equal(looksTextualBytes(new Uint8Array([0x00, 0x01, 0x02]), "unknown.bin"), false);
  assert.equal(suggestMotionVideoFileName("IMG_2048.JPG"), "IMG_2048-live.mp4");
  assert.equal(formatMediaBytes(1536), "1.5 KB");
});

test("parseImageDimensionsFromBytes parses PNG, GIF, JPEG (with EXIF), and WebP", () => {
  assert.deepEqual(parseImageDimensionsFromBytes(makePngHeader(1920, 1080)), {
    width: 1920,
    height: 1080,
  });
  assert.deepEqual(parseImageDimensionsFromBytes(makeGifHeader(320, 240)), {
    width: 320,
    height: 240,
  });
  assert.deepEqual(parseImageDimensionsFromBytes(makeJpegWithSof0(4000, 3000)), {
    width: 4000,
    height: 3000,
  });
  assert.deepEqual(parseImageDimensionsFromBytes(makeJpegWithSof0(4000, 3000, 6)), {
    width: 3000,
    height: 4000,
  });
  assert.deepEqual(parseImageDimensionsFromBytes(makeWebpVp8x(600, 4800)), {
    width: 600,
    height: 4800,
  });
  assert.equal(parseImageDimensionsFromBytes(new Uint8Array([1, 2, 3])), null);
});

test("extractMotionPhotoVideo supports XMP v2, MicroVideo v1, binary fallback, and rejects plain photos", () => {
  const mp4 = makeMinimalMp4("mp42");

  // Motion Photo v2 XMP
  const xmpV2 = `<Container:Item Item:Mime="video/mp4" Item:Semantic="MotionPhoto" Item:Length="${mp4.byteLength}"/>`;
  const jpegV2 = makeJpegWithSof0(1600, 1200, null, xmpV2);
  const motionV2 = concatBytes(jpegV2, mp4);
  const resV2 = extractMotionPhotoVideo(motionV2);
  assert.ok(resV2);
  assert.equal(resV2.offset, jpegV2.byteLength);
  assert.equal(resV2.videoBytes.byteLength, mp4.byteLength);
  assert.equal(isMotionPhotoBytes(motionV2), true);

  // MicroVideo v1 XMP
  const xmpV1 = `<rdf:Description GCamera:MicroVideo="1" GCamera:MicroVideoOffset="${mp4.byteLength}"/>`;
  const jpegV1 = makeJpegWithSof0(1600, 1200, null, xmpV1);
  const motionV1 = concatBytes(jpegV1, mp4);
  const resV1 = extractMotionPhotoVideo(motionV1);
  assert.ok(resV1);
  assert.equal(resV1.offset, jpegV1.byteLength);

  // Binary fallback without XMP metadata (e.g. Samsung/Xiaomi stripped XMP)
  const plainJpeg = makeJpegWithSof0(1600, 1200);
  const motionRaw = concatBytes(plainJpeg, new Uint8Array(64), mp4);
  const resRaw = extractMotionPhotoVideo(motionRaw);
  assert.ok(resRaw);
  assert.equal(resRaw.offset, plainJpeg.byteLength + 64);

  // False-positive guard: plain JPEG without appended MP4
  const paddedPlain = concatBytes(plainJpeg, new Uint8Array(256));
  assert.equal(extractMotionPhotoVideo(paddedPlain), null);
  assert.equal(isMotionPhotoBytes(paddedPlain), false);

  // False-positive guard: PNG is never treated as a single-file JPEG/WebP Motion Photo
  const fakePng = concatBytes(makePngHeader(800, 600), new Uint8Array(64), mp4);
  assert.equal(extractMotionPhotoVideo(fakePng), null);
});

test("sanitizeImageMeta preserves motionPhoto flag and enforces positive integer bounds", () => {
  assert.deepEqual(
    sanitizeImageMeta({ width: 800.4, height: 600.6, mime: "IMAGE/JPEG", motionPhoto: true }),
    {
      width: 800,
      height: 601,
      mime: "image/jpeg",
      motionPhoto: true,
    },
  );
  assert.equal(sanitizeImageMeta({ width: 0, height: 100 }), undefined);
  assert.equal(sanitizeImageMeta({ width: 100, height: -5 }), undefined);
  assert.equal(sanitizeImageMeta({ width: 100000, height: 100 }), undefined);
  assert.equal(sanitizeImageMeta(null), undefined);
});

test("computeBubbleImageBox clamps extreme aspect ratios cleanly", () => {
  assert.equal(classifyImageAspect(1600, 900), "normal");
  assert.equal(classifyImageAspect(600, 4800), "tall");
  assert.equal(classifyImageAspect(4000, 300), "wide");
  assert.equal(classifyImageAspect(64, 64), "tiny");

  const tallBox = computeBubbleImageBox(600, 4800, 300, 320);
  assert.equal(tallBox.aspectClass, "tall");
  assert.equal(tallBox.cropped, true);
  assert.equal(tallBox.objectPosition, "top");
  assert.ok(tallBox.width >= 150 && tallBox.width <= 300);
  assert.ok(tallBox.height >= 220 && tallBox.height <= 320);

  const wideBox = computeBubbleImageBox(4000, 300, 300, 320);
  assert.equal(wideBox.aspectClass, "wide");
  assert.equal(wideBox.cropped, true);
  assert.ok(wideBox.height >= 104);

  const tinyBox = computeBubbleImageBox(64, 64, 300, 320);
  assert.equal(tinyBox.aspectClass, "tiny");
  assert.equal(tinyBox.width, 64);
  assert.equal(tinyBox.height, 64);
});

test("computeViewerZoomPlan adapts initial/secondary/max zoom for extreme ratios", () => {
  const tallPlan = computeViewerZoomPlan(600, 4800, 1200, 800);
  assert.equal(tallPlan.aspectClass, "tall");
  assert.equal(tallPlan.alignTop, true);
  const fit = Math.min(1200 / 600, 800 / 4800);
  assert.ok(tallPlan.initial > fit * 3);
  assert.ok(Math.abs(tallPlan.secondary - fit) < 0.001);

  const widePlan = computeViewerZoomPlan(6000, 300, 1200, 800);
  assert.equal(widePlan.aspectClass, "wide");
  assert.equal(widePlan.alignTop, false);
  assert.ok(widePlan.secondary > widePlan.initial * 2);
  assert.ok(widePlan.max >= (800 / 300) * 1.5);

  const tinyPlan = computeViewerZoomPlan(64, 64, 1200, 800);
  assert.equal(tinyPlan.aspectClass, "tiny");
  assert.equal(tinyPlan.initial, 1);
  assert.ok(tinyPlan.max >= 8);
});

test("backdrop cycle and rotation/flip transform CSS behave deterministically", () => {
  assert.equal(nextBackdropMode("auto"), "dark");
  assert.equal(nextBackdropMode("dark"), "light");
  assert.equal(nextBackdropMode("light"), "auto");

  assert.equal(buildImageTransformCss(0, false), "");
  assert.equal(buildImageTransformCss(90, false), "rotate(90deg)");
  assert.equal(buildImageTransformCss(-90, true), "rotate(270deg) scaleX(-1)");
});

function buildTiffWithFullExif() {
  // Build a complete Little-Endian TIFF block with IFD0 + ExifIFD + GPSIFD
  const buf = new Uint8Array(512);
  const dv = new DataView(buf.buffer);
  const enc = new TextEncoder();

  // Header: II 0x002A, IFD0 at 8
  buf[0] = 0x49;
  buf[1] = 0x49;
  dv.setUint16(2, 0x002a, true);
  dv.setUint32(4, 8, true);

  let dataCursor = 320;
  const writeString = (str) => {
    const bytes = enc.encode(`${str}\0`);
    const off = dataCursor;
    buf.set(bytes, off);
    dataCursor += bytes.length;
    return { off, len: bytes.length };
  };
  const writeRationals = (pairs, signed = false) => {
    const off = dataCursor;
    for (const [n, d] of pairs) {
      if (signed) {
        dv.setInt32(dataCursor, n, true);
        dv.setInt32(dataCursor + 4, d, true);
      } else {
        dv.setUint32(dataCursor, n, true);
        dv.setUint32(dataCursor + 4, d, true);
      }
      dataCursor += 8;
    }
    return off;
  };

  const makeStr = writeString("Leica Camera AG");
  const modelStr = writeString("LEICA Q3");
  const lensStr = writeString("SUMMILUX 1:1.7/28 ASPH.");
  const dateStr = writeString("2026:08:15 18:42:10");
  const expOff = writeRationals([[1, 250]]);
  const fnumOff = writeRationals([[17, 10]]);
  const biasOff = writeRationals([[-3, 10]], true);
  const focalOff = writeRationals([[28, 1]]);
  const latOff = writeRationals([
    [35, 1],
    [40, 1],
    [5232, 100],
  ]);
  const lonOff = writeRationals([
    [139, 1],
    [46, 1],
    [156, 100],
  ]);

  const exifIfdStart = 100;
  const gpsIfdStart = 220;

  // IFD0 at offset 8 (5 entries)
  const writeEntry = (pos, tag, type, count, valOrOff) => {
    dv.setUint16(pos, tag, true);
    dv.setUint16(pos + 2, type, true);
    dv.setUint32(pos + 4, count, true);
    dv.setUint32(pos + 8, valOrOff, true);
  };
  dv.setUint16(8, 5, true);
  writeEntry(10, 0x010f, 2, makeStr.len, makeStr.off);
  writeEntry(22, 0x0110, 2, modelStr.len, modelStr.off);
  writeEntry(34, 0x0112, 3, 1, 1);
  writeEntry(46, 0x8769, 4, 1, exifIfdStart);
  writeEntry(58, 0x8825, 4, 1, gpsIfdStart);

  // ExifIFD at offset 100 (8 entries)
  dv.setUint16(exifIfdStart, 8, true);
  writeEntry(exifIfdStart + 2, 0x829a, 5, 1, expOff);
  writeEntry(exifIfdStart + 14, 0x829d, 5, 1, fnumOff);
  writeEntry(exifIfdStart + 26, 0x8827, 3, 1, 200);
  writeEntry(exifIfdStart + 38, 0x9003, 2, dateStr.len, dateStr.off);
  writeEntry(exifIfdStart + 50, 0x9204, 10, 1, biasOff);
  writeEntry(exifIfdStart + 62, 0x920a, 5, 1, focalOff);
  writeEntry(exifIfdStart + 74, 0xa001, 3, 1, 1);
  writeEntry(exifIfdStart + 86, 0xa434, 2, lensStr.len, lensStr.off);

  // GPSIFD at offset 220 (4 entries)
  dv.setUint16(gpsIfdStart, 4, true);
  writeEntry(gpsIfdStart + 2, 0x0001, 2, 2, 0x004e); // "N\0"
  writeEntry(gpsIfdStart + 14, 0x0002, 5, 3, latOff);
  writeEntry(gpsIfdStart + 26, 0x0003, 2, 2, 0x0045); // "E\0"
  writeEntry(gpsIfdStart + 38, 0x0004, 5, 3, lonOff);

  return buf.subarray(0, dataCursor);
}

test("parseExifFromBytes decodes JPEG APP1 and PNG eXIf camera, lens, exposure, and GPS tags", () => {
  const tiff = buildTiffWithFullExif();
  // Wrap in JPEG APP1 Exif\0\0
  const exifHeader = new Uint8Array([0x45, 0x78, 0x69, 0x66, 0x00, 0x00]);
  const app1Payload = concatBytes(exifHeader, tiff);
  const app1 = new Uint8Array(4 + app1Payload.byteLength);
  app1[0] = 0xff;
  app1[1] = 0xe1;
  new DataView(app1.buffer).setUint16(2, app1Payload.byteLength + 2, false);
  app1.set(app1Payload, 4);
  const jpeg = concatBytes(new Uint8Array([0xff, 0xd8]), app1, new Uint8Array([0xff, 0xd9]));

  const exif = parseExifFromBytes(jpeg);
  assert.ok(exif);
  assert.equal(exif.make, "Leica Camera AG");
  assert.equal(exif.model, "LEICA Q3");
  assert.equal(exif.lensModel, "SUMMILUX 1:1.7/28 ASPH.");
  assert.equal(exif.dateTimeOriginal, "2026:08:15 18:42:10");
  assert.equal(exif.exposureTimeLabel, "1/250 s");
  assert.equal(exif.fNumberLabel, "f/1.7");
  assert.equal(exif.iso, 200);
  assert.equal(exif.exposureBiasLabel, "-0.3 EV");
  assert.equal(exif.focalLengthLabel, "28 mm");
  assert.equal(exif.colorSpace, 1);
  assert.ok(exif.gpsLatitude && Math.abs(exif.gpsLatitude - 35.6812) < 0.001);
  assert.ok(exif.gpsLongitude && Math.abs(exif.gpsLongitude - 139.7671) < 0.001);
  assert.equal(exif.gpsLabel, "35.6812° N, 139.7671° E");

  // Also test PNG eXIf chunk
  const pngSig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const chunk = new Uint8Array(12 + tiff.byteLength);
  new DataView(chunk.buffer).setUint32(0, tiff.byteLength, false);
  chunk.set([0x65, 0x58, 0x49, 0x66], 4); // eXIf
  chunk.set(tiff, 8);
  const pngExif = parseExifFromBytes(concatBytes(pngSig, chunk));
  assert.equal(pngExif?.model, "LEICA Q3");

  assert.equal(formatShutterSpeed(0.004), "1/250 s");
  assert.equal(formatShutterSpeed(2.5), "2.5 s");
  assert.equal(formatAspectRatioLabel(1200, 800), "3:2");
  assert.equal(formatAspectRatioLabel(1920, 1080), "16:9");
  assert.equal(formatAspectRatioLabel(600, 4800), "1:8");
});

test("computeRgbaHistogram calculates RGB/Luma bins, tonal percentages, and alpha detection", () => {
  // 4 pixels: pure red (255,0,0,255), pure white (255,255,255,255), dark gray (20,20,20,255), transparent (0,0,0,0)
  const rgba = new Uint8ClampedArray([
    255, 0, 0, 255,
    255, 255, 255, 255,
    20, 20, 20, 255,
    0, 0, 0, 0,
  ]);
  const hist = computeRgbaHistogram(rgba);
  assert.equal(hist.pixelCount, 3);
  assert.equal(hist.hasAlpha, true);
  assert.equal(hist.r[255], 2);
  assert.equal(hist.g[0], 1);
  assert.equal(hist.g[255], 1);
  assert.equal(hist.b[20], 1);
  assert.equal(hist.luma[255], 1);
  assert.equal(hist.luma[20], 1);
  assert.equal(hist.luma[54], 1); // 0.2126 * 255 ≈ 54
  assert.equal(hist.shadowPct, 67);
  assert.equal(hist.highlightPct, 33);
});

test("resolveMediaSpec & audio helpers recognize audio extensions and MIME hints", () => {
  assert.equal(getAudioMimeType("track.mp3"), "audio/mpeg");
  assert.equal(getAudioMimeType("voice.m4a"), "audio/mp4");
  assert.equal(getAudioMimeType("master.FLAC"), "audio/flac");
  assert.equal(isAudioFileName("podcast.opus"), true);
  assert.equal(isAudioFileName("clip.mp4"), false);
  assert.deepEqual(resolveMediaSpec("song.mp3"), { kind: "audio", mime: "audio/mpeg" });
  assert.deepEqual(resolveMediaSpec("lossless.flac"), { kind: "audio", mime: "audio/flac" });
  assert.deepEqual(resolveMediaSpec("memo", "audio/ogg; codecs=opus"), {
    kind: "audio",
    mime: "audio/ogg",
  });
});

test("sniffStreamContainer, selectMp4Tracks, and buffer range helpers behave accurately", () => {
  const ftyp = new Uint8Array([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d]);
  assert.equal(sniffStreamContainer(ftyp, "application/octet-stream"), "mp4");

  const webmHdr = new Uint8Array([
    0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d, // "webm"
  ]);
  assert.equal(sniffStreamContainer(webmHdr, "video/webm"), "webm");

  const mkvHdr = new Uint8Array([
    0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x82, 0x88,
    0x6d, 0x61, 0x74, 0x72, 0x6f, 0x73, 0x6b, 0x61, // "matroska"
  ]);
  assert.equal(sniffStreamContainer(mkvHdr, "video/x-matroska"), "other");
  assert.equal(sniffStreamContainer(new Uint8Array([0x49, 0x44, 0x33]), "audio/mpeg"), "mp3");

  assert.equal(
    buildMp4TrackMime({ codec: "avc1.64001f", type: "video" }),
    'video/mp4; codecs="avc1.64001f"',
  );
  assert.equal(
    buildMp4TrackMime({ codec: "mp4a.40.2", type: "audio" }),
    'audio/mp4; codecs="mp4a.40.2"',
  );

  const selected = selectMp4Tracks(
    {
      videoTracks: [
        { id: 1, codec: "hev1.bad", type: "video" },
        { id: 2, codec: "avc1.64001f", type: "video" },
      ],
      audioTracks: [{ id: 3, codec: "mp4a.40.2", type: "audio" }],
    },
    (mime) => mime.includes("avc1") || mime.includes("mp4a"),
  );
  assert.equal(selected.length, 2);
  assert.equal(selected[0].track.id, 2);
  assert.equal(selected[1].track.id, 3);

  const ranges = {
    length: 2,
    start: (i) => (i === 0 ? 0 : 40),
    end: (i) => (i === 0 ? 15 : 65),
  };
  assert.equal(bufferedAheadSeconds(ranges, 5), 10);
  assert.equal(bufferedAheadSeconds(ranges, 25), 0);
  assert.equal(isTimeBuffered(ranges, 10), true);
  assert.equal(isTimeBuffered(ranges, 25), false);
  assert.equal(isTimeBuffered(ranges, 50), true);
});

test("attachStreamingMedia uses Native 206 URL fast-path, Web small Blob, and fails cleanly on huge unstreamable MKV", async () => {
  const closedHandles = [];
  const makeFakeEl = () => ({
    src: "",
    srcObject: null,
    paused: false,
    pause() {
      this.paused = true;
    },
    removeAttribute(attr) {
      if (attr === "src") this.src = "";
    },
    load() {},
  });

  // 1. Native HTTP 206 fast-path keeps handle open until dispose(), then closes it.
  const nativeEl = makeFakeEl();
  const nativeSession = await attachStreamingMedia({
    fs: {
      open: async () => 42,
      getReadUrl: async (id) => `http://127.0.0.1:45555/_spacekernel/fs-media/tok/${id}`,
      readRange: async () => ({ data: new Uint8Array([0]), totalSize: 2_500_000_000, eof: false }),
      close: async (id) => {
        closedHandles.push(id);
      },
    },
    path: "/open/h1/movie.mkv",
    mime: "video/x-matroska",
    mediaEl: nativeEl,
  });
  assert.equal(nativeSession.mode, "native-http");
  assert.equal(nativeSession.totalSize, 2_500_000_000);
  assert.equal(nativeEl.src, "http://127.0.0.1:45555/_spacekernel/fs-media/tok/42");
  assert.deepEqual(closedHandles, []);
  nativeSession.dispose();
  assert.deepEqual(closedHandles, [42]);
  assert.equal(nativeEl.src, "");

  // 2. Web small audio file uses Blob path and closes handle immediately.
  const prevCreate = URL.createObjectURL;
  const prevRevoke = URL.revokeObjectURL;
  const revoked = [];
  URL.createObjectURL = () => "blob:test-audio-1";
  URL.revokeObjectURL = (u) => revoked.push(u);
  try {
    const audioEl = makeFakeEl();
    const audioBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x10, 0x00, 0x00, 0x00]);
    const audioSession = await attachStreamingMedia({
      fs: {
        open: async () => 7,
        getReadUrl: async () => null,
        readRange: async () => ({ data: audioBytes, totalSize: audioBytes.byteLength, eof: true }),
        close: async (id) => {
          closedHandles.push(id);
        },
      },
      path: "/open/h2/clip.wav",
      mime: "audio/wav",
      mediaEl: audioEl,
    });
    assert.equal(audioSession.mode, "blob");
    assert.equal(audioEl.src, "blob:test-audio-1");
    assert.equal(audioSession.bytes, undefined, "blob mode should not retain a duplicate JS heap copy");
    assert.deepEqual(closedHandles, [42, 7]);
    audioSession.dispose();
    assert.deepEqual(revoked, ["blob:test-audio-1"]);
  } finally {
    URL.createObjectURL = prevCreate;
    URL.revokeObjectURL = prevRevoke;
  }

  // 3. Web huge non-MSE Matroska file fails cleanly with STREAM_UNSUPPORTED and closes handle.
  const mkvHdr = new Uint8Array([
    0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x82, 0x88,
    0x6d, 0x61, 0x74, 0x72, 0x6f, 0x73, 0x6b, 0x61,
  ]);
  await assert.rejects(
    () =>
      attachStreamingMedia({
        fs: {
          open: async () => 99,
          getReadUrl: async () => null,
          readRange: async () => ({ data: mkvHdr, totalSize: 300 * 1024 * 1024, eof: false }),
          close: async (id) => {
            closedHandles.push(id);
          },
        },
        path: "/open/h3/huge.mkv",
        mime: "video/x-matroska",
        mediaEl: makeFakeEl(),
      }),
    (err) => err instanceof StreamingMediaError && err.code === "STREAM_UNSUPPORTED",
  );
  assert.deepEqual(closedHandles, [42, 7, 99]);
});

test("attachStreamingMedia multi-chunk Blob path builds Blob directly from parts (no duplicate merge)", async () => {
  const prevCreate = URL.createObjectURL;
  const prevRevoke = URL.revokeObjectURL;
  let capturedBlob = null;
  URL.createObjectURL = (blob) => {
    capturedBlob = blob;
    return "blob:multi-chunk";
  };
  URL.revokeObjectURL = () => {};

  const full = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  try {
    const mediaEl = {
      src: "",
      srcObject: null,
      pause() {},
      removeAttribute() {
        this.src = "";
      },
      load() {},
    };
    const session = await attachStreamingMedia({
      fs: {
        open: async () => 11,
        readRange: async (_id, offset, _len) => {
          const slice = full.subarray(offset, Math.min(full.byteLength, offset + 4));
          return {
            data: slice,
            totalSize: full.byteLength,
            eof: offset + slice.byteLength >= full.byteLength,
          };
        },
        close: async () => {},
      },
      path: "/open/h/audio.wav",
      mime: "audio/wav",
      mediaEl,
    });
    assert.equal(session.mode, "blob");
    assert.equal(session.bytes, undefined);
    assert.ok(capturedBlob instanceof Blob);
    assert.equal(capturedBlob.type, "audio/wav");
    assert.deepEqual(new Uint8Array(await capturedBlob.arrayBuffer()), full);
    session.dispose();
  } finally {
    URL.createObjectURL = prevCreate;
    URL.revokeObjectURL = prevRevoke;
  }
});

test("attachDirectMseStream preserves prefix for backward seeks and handles seeking after QuotaExceededError", async () => {
  const prevMS = globalThis.MediaSource;
  const prevManaged = globalThis.ManagedMediaSource;
  const prevCreate = URL.createObjectURL;
  const prevRevoke = URL.revokeObjectURL;
  URL.createObjectURL = () => "blob:mse-direct";
  URL.revokeObjectURL = () => {};

  const removedRanges = [];
  let appendCalls = 0;
  let throwQuotaOnAppend = false;

  class FakeSourceBuffer extends EventTarget {
    updating = false;
    _ranges = [];
    _streamTime = 0;
    get buffered() {
      const r = this._ranges;
      return {
        length: r.length,
        start: (i) => r[i][0],
        end: (i) => r[i][1],
      };
    }
    appendBuffer() {
      if (throwQuotaOnAppend) {
        throwQuotaOnAppend = false;
        throw new DOMException("quota exceeded", "QuotaExceededError");
      }
      appendCalls += 1;
      const segStart = this._streamTime;
      const segEnd = segStart + 15;
      this._streamTime = segEnd;
      if (this._ranges.length === 0) {
        this._ranges = [[segStart, segEnd]];
      } else {
        this._ranges = [[this._ranges[0][0], segEnd]];
      }
      queueMicrotask(() => this.dispatchEvent(new Event("updateend")));
    }
    remove(start, end) {
      removedRanges.push([start, end]);
      if (this._ranges.length > 0) {
        const curEnd = this._ranges[0][1];
        this._ranges = end >= curEnd ? [] : [[end, curEnd]];
      }
      queueMicrotask(() => this.dispatchEvent(new Event("updateend")));
    }
    abort() {
      this._streamTime = 0;
    }
  }

  let activeSb = null;
  class FakeMediaSource extends EventTarget {
    static isTypeSupported() {
      return true;
    }
    readyState = "open";
    addSourceBuffer() {
      activeSb = new FakeSourceBuffer();
      return activeSb;
    }
    endOfStream() {
      this.readyState = "ended";
    }
  }

  globalThis.MediaSource = FakeMediaSource;
  delete globalThis.ManagedMediaSource;

  try {
    const mediaEl = new EventTarget();
    Object.assign(mediaEl, {
      src: "",
      srcObject: null,
      readyState: 2,
      currentTime: 0,
      pause() {},
      removeAttribute() {
        this.src = "";
      },
      load() {},
    });
    Object.defineProperty(mediaEl, "buffered", {
      get() {
        return activeSb ? activeSb.buffered : { length: 0, start: () => 0, end: () => 0 };
      },
    });

    const readOffsets = [];
    const totalSize = 4 * 1024 * 1024;
    const chunkPayload = new Uint8Array(64);
    chunkPayload.set([0x49, 0x44, 0x33], 0); // ID3 mp3

    const session = await attachStreamingMedia({
      fs: {
        open: async () => 55,
        readRange: async (_id, offset) => {
          readOffsets.push(offset);
          return {
            data: chunkPayload,
            totalSize,
            eof: false,
          };
        },
        close: async () => {},
      },
      path: "/open/h/podcast.mp3",
      mime: "audio/mpeg",
      mediaEl,
      mseThresholdBytes: 0,
    });

    assert.equal(session.mode, "mse-direct");
    await new Promise((r) => setTimeout(r, 25));
    // Playback advances to 45s (past 30s): normal direct MSE must NOT evict behind 0!
    mediaEl.currentTime = 45;
    mediaEl.dispatchEvent(new Event("timeupdate"));
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(removedRanges.length, 0, "normal direct MSE must keep prefix for backward seeks");

    // Simulate QuotaExceededError on next append -> evicts trailing buffer behind currentTime
    throwQuotaOnAppend = true;
    mediaEl.currentTime = 90;
    mediaEl.dispatchEvent(new Event("timeupdate"));
    await new Promise((r) => setTimeout(r, 25));
    assert.ok(removedRanges.length >= 1, "QuotaExceededError should trigger trailing eviction");

    // Now seek backward into evicted [0, 88) region -> seeking handler must rewind and re-stream!
    const appendsBeforeRewind = appendCalls;
    mediaEl.currentTime = 2;
    mediaEl.dispatchEvent(new Event("seeking"));
    await new Promise((r) => setTimeout(r, 35));
    assert.ok(appendCalls > appendsBeforeRewind, "seeking into evicted region must rewind and append");
    assert.equal(activeSb.buffered.start(0), 0, "rewound stream must re-buffer from t=0");

    session.dispose();
  } finally {
    if (prevMS === undefined) delete globalThis.MediaSource;
    else globalThis.MediaSource = prevMS;
    if (prevManaged !== undefined) globalThis.ManagedMediaSource = prevManaged;
    URL.createObjectURL = prevCreate;
    URL.revokeObjectURL = prevRevoke;
  }
});

test("createSlideUrlCache enforces sliding-window LRU eviction and protects active neighbors", () => {
  const revoked = [];
  const evicted = [];
  const cache = createSlideUrlCache({
    maxEntries: 4,
    protectedRadius: 1,
    revokeUrl: (url) => revoked.push(url),
    onEvict: (idx) => evicted.push(idx),
  });

  // Load slides 0..5 as user navigates forward to index 5
  for (let i = 0; i <= 5; i++) {
    cache.set(i, { src: `blob:img-${i}`, motionVideoUrl: `blob:mov-${i}` }, i);
  }
  assert.equal(cache.size, 4);
  assert.deepEqual(evicted, [0, 1]);
  assert.deepEqual(revoked, ["blob:img-0", "blob:mov-0", "blob:img-1", "blob:mov-1"]);
  assert.equal(cache.has(0), false);
  assert.equal(cache.has(1), false);
  assert.equal(cache.has(4), true);
  assert.equal(cache.has(5), true);

  // Touch slide 2 so slide 3 becomes the LRU candidate
  cache.touch(2, 5);
  cache.set(6, { src: "blob:img-6" }, 6);
  assert.equal(cache.has(3), false);
  assert.equal(cache.has(2), true);
  assert.equal(cache.has(5), true);
  assert.equal(cache.has(6), true);

  cache.clear();
  assert.equal(cache.size, 0);
  assert.ok(revoked.includes("blob:img-6"));
});

test("extractMotionPhotoVideo avoids full-buffer scan on large plain JPEG/WebP and supports WebP trailers", () => {
  // Large 12 MiB plain JPEG ending with EOI (0xff 0xd9) rejects in O(1) without full scan.
  const largePlainJpeg = new Uint8Array(12 * 1024 * 1024);
  largePlainJpeg[0] = 0xff;
  largePlainJpeg[1] = 0xd8;
  largePlainJpeg[largePlainJpeg.length - 2] = 0xff;
  largePlainJpeg[largePlainJpeg.length - 1] = 0xd9;
  const t0 = performance.now();
  assert.equal(extractMotionPhotoVideo(largePlainJpeg), null);
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 200, `expected O(1) EOI fast-reject, took ${elapsedMs.toFixed(1)}ms`);

  // WebP with exact RIFF size (>= 128 total bytes with MP4) and appended MP4 is detected via RIFF trailer offset.
  const webpHead = makeWebpVp8x(800, 600);
  const webp = concatBytes(webpHead, new Uint8Array(64));
  new DataView(webp.buffer).setUint32(4, webp.byteLength - 8, true);
  const mp4 = makeMinimalMp4("isom");
  const webpMotion = concatBytes(webp, mp4);
  const extracted = extractMotionPhotoVideo(webpMotion);
  assert.ok(extracted);
  assert.equal(extracted.offset, webp.byteLength);

  // Plain WebP with no trailer rejects in O(1) via RIFF size.
  const plainLargeWebp = new Uint8Array(1024);
  plainLargeWebp.set(webp, 0);
  new DataView(plainLargeWebp.buffer).setUint32(4, plainLargeWebp.byteLength - 8, true);
  assert.equal(extractMotionPhotoVideo(plainLargeWebp), null);
});
