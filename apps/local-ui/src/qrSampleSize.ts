/** Keep the sender's bundled 1024px QR images at their original module size. */
export function qrSampleSize(width: number, height: number, uploadedImage = false) {
  const limit = uploadedImage ? 1024 : 900;
  const scale = Math.min(1, limit / Math.max(width, height));
  return [Math.round(width * scale), Math.round(height * scale)] as const;
}
