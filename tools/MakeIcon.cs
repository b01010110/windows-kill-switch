using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

internal static class MakeIcon
{
    static readonly int[] Sizes = { 16, 20, 24, 32, 40, 48, 64, 128, 256 };

    static byte[] Draw(int size)
    {
        var visual = new DrawingVisual();
        using (var g = visual.RenderOpen())
        {
            double scale = size / 64.0;
            g.PushTransform(new ScaleTransform(scale, scale));
            var dark = new SolidColorBrush(Color.FromRgb(11, 42, 62));
            var tile = new LinearGradientBrush(Color.FromRgb(28, 73, 99), Color.FromRgb(7, 28, 49), 80);
            g.DrawRoundedRectangle(tile, null, new Rect(1,1,62,62), 15,15);
            var mint = new LinearGradientBrush(Color.FromRgb(90, 247, 203), Color.FromRgb(15, 182, 163), 70);
            g.DrawGeometry(mint, null, Geometry.Parse("M32,6 L55,15 L55,29 Q55,47 32,58 Q9,47 9,29 L9,15 Z"));
            var line = new Pen(dark, size <= 20 ? 6 : 5) { StartLineCap=PenLineCap.Round, EndLineCap=PenLineCap.Round };
            g.DrawGeometry(null, line, Geometry.Parse("M23,22 A13,13 0 1 0 41,22"));
            g.DrawLine(line, new Point(32,16), new Point(32,29));
            g.Pop();
        }
        var frame = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
        frame.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(frame));
        using (var stream = new MemoryStream()) { encoder.Save(stream); return stream.ToArray(); }
    }

    [STAThread]
    public static void Main()
    {
        var frames = Sizes.Select(Draw).ToArray();
        File.WriteAllBytes("obj/icon.png", frames.Last());
        using (var output = new BinaryWriter(File.Create("obj/KillSwitch.ico")))
        {
            output.Write((ushort)0); output.Write((ushort)1); output.Write((ushort)Sizes.Length);
            int offset = 6 + 16 * Sizes.Length;
            for (int i = 0; i < Sizes.Length; i++)
            {
                output.Write((byte)Sizes[i]); output.Write((byte)Sizes[i]);
                output.Write((ushort)0); output.Write((ushort)1); output.Write((ushort)32);
                output.Write(frames[i].Length); output.Write(offset);
                offset += frames[i].Length;
            }
            foreach (var frame in frames) output.Write(frame);
        }
    }
}
