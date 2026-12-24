using System;
using System.Collections.Generic;

namespace CSharpAgent
{
    internal struct DirtyRect
    {
        internal uint X;
        internal uint Y;
        internal uint Width;
        internal uint Height;
    }

    internal static class ImageProcessor
    {
        private static uint PixelSad(byte[] image, int i, byte[] other, int j)
        {
            var r = image[i] - other[j];
            var g = image[i + 1] - other[j + 1];
            var b = image[i + 2] - other[j + 2];
            return (uint)((r < 0 ? -r : r) + (g < 0 ? -g : g) + (b < 0 ? -b : b));
        }

        private static bool ScanPixels(byte[] current, int cur, byte[] previous, int prev, uint n,
            uint threshold, ref bool anyDrift)
        {
            for (var i = 0u; i < n; i++, cur += 3, prev += 3)
            {
                var sad = PixelSad(current, cur, previous, prev);
                if (sad > threshold)
                    return true;
                if (sad != 0)
                    anyDrift = true;
            }
            return false;
        }

        internal static DirtyRect[] FindDirtyRects(byte[] current, byte[] previous, uint width, uint height,
            uint tileSize, uint threshold)
        {
            var tilesX = (width + tileSize - 1) / tileSize;
            var tilesY = (height + tileSize - 1) / tileSize;

            var dirty = new bool[tilesX * tilesY];

            for (var ty = 0u; ty < tilesY; ty++)
            {
                var startY = ty * tileSize;
                var endY = startY + tileSize;
                if (endY > height) endY = height;

                for (var tx = 0u; tx < tilesX; tx++)
                {
                    var startX = tx * tileSize;
                    var endX = startX + tileSize;
                    if (endX > width) endX = width;

                    var tileDirty = false;
                    var anyDrift = false;
                    for (var y = startY; y < endY && !tileDirty; y++)
                    {
                        var rowBytes = (int)(y * width + startX) * 3;
                        if (ScanPixels(current, rowBytes, previous, rowBytes, endX - startX, threshold, ref anyDrift))
                            tileDirty = true;
                    }

                    if (tileDirty)
                    {
                        dirty[ty * tilesX + tx] = true;
                    }
                    else if (anyDrift)
                    {
                        for (var y = startY; y < endY; y++)
                        {
                            var rowBytes = (int)(y * width + startX) * 3;
                            Buffer.BlockCopy(previous, rowBytes, current, rowBytes, (int)(endX - startX) * 3);
                        }
                    }
                }
            }

            return MergeDirtyTiles(dirty, tilesX, tilesY, tileSize, width, height);
        }

        private static DirtyRect[] MergeDirtyTiles(bool[] dirty, uint tilesX, uint tilesY, uint tileSize,
            uint width, uint height)
        {
            var rects = new List<DirtyRect>();

            var visited = new bool[tilesX * tilesY];

            for (var ty = 0u; ty < tilesY; ty++)
            {
                var tx = 0u;
                while (tx < tilesX)
                {
                    if (!dirty[ty * tilesX + tx] || visited[ty * tilesX + tx])
                    {
                        tx++;
                        continue;
                    }

                    // Find the end of the horizontal run of dirty tiles
                    var runStart = tx;
                    while (tx < tilesX && dirty[ty * tilesX + tx] && !visited[ty * tilesX + tx])
                        tx++;
                    var runEnd = tx; // exclusive

                    // Extend downward: check if subsequent rows have the same dirty span
                    var rowEnd = ty + 1;
                    while (rowEnd < tilesY)
                    {
                        var canExtend = true;
                        for (var cx = runStart; cx < runEnd; cx++)
                        {
                            if (!dirty[rowEnd * tilesX + cx] || visited[rowEnd * tilesX + cx])
                            {
                                canExtend = false;
                                break;
                            }
                        }
                        if (!canExtend)
                            break;
                        rowEnd++;
                    }

                    // Mark all tiles in this rectangle as visited
                    for (var ry = ty; ry < rowEnd; ry++)
                        for (var cx = runStart; cx < runEnd; cx++)
                            visited[ry * tilesX + cx] = true;

                    // Convert tile coordinates to pixel coordinates
                    var pixelX = runStart * tileSize;
                    var pixelY = ty * tileSize;
                    var spanW = (runEnd - runStart) * tileSize;
                    var spanH = (rowEnd - ty) * tileSize;

                    // Clamp to image bounds; the JPEG encoder pads partial MCUs
                    // internally, so edge-clamped widths are emitted as-is
                    var pixelW = spanW;
                    var pixelH = spanH;
                    if (pixelX + pixelW > width) pixelW = width - pixelX;
                    if (pixelY + pixelH > height) pixelH = height - pixelY;

                    // Filter on the tile-span size, not the clamped size: an edge rect
                    // narrower than 32 px still covers a full dirty tile
                    if (spanW >= 32 && spanH >= 32)
                    {
                        var rect = new DirtyRect();
                        rect.X = pixelX;
                        rect.Y = pixelY;
                        rect.Width = pixelW;
                        rect.Height = pixelH;
                        rects.Add(rect);
                    }
                }
            }

            return rects.ToArray();
        }
    }
}
