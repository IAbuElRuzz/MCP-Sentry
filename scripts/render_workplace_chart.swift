import AppKit
let width = 1600, height = 1220
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
func color(_ r: CGFloat,_ g: CGFloat,_ b: CGFloat) -> NSColor { NSColor(calibratedRed:r/255,green:g/255,blue:b/255,alpha:1) }
let white = color(237,242,242), mint = color(151,236,190), coral = color(255,169,150)
func text(_ s: String,_ x: CGFloat,_ top: CGFloat,_ size: CGFloat,_ c: NSColor,_ mono: Bool = false) {
 let f = mono ? NSFont.monospacedSystemFont(ofSize:size,weight:.medium) : NSFont.systemFont(ofSize:size,weight:.semibold)
 (s as NSString).draw(at:NSPoint(x:x,y:CGFloat(height)-top-size*1.25),withAttributes:[.font:f,.foregroundColor:c])
}
color(10,17,26).setFill(); NSRect(x:0,y:0,width:width,height:height).fill()
text("MCP-Sentry / WORKPLACE CONTEXT",70,44,23,mint)
text("AI can act. Who sets the boundaries?",70,96,49,white)
text("Three findings from 2025 research · separate populations, not a trend",70,171,24,color(164,179,191))
let rows: [(String,String,String,Double,String)] = [
 ("46%", "Leaders reporting agent-driven automation", "Their organizations use agents to fully automate workflows or business processes.", 46, "Microsoft Work Trend Index · surveyed leaders · April 2025"),
 ("63%", "AI governance missing or still in development", "Among breached organizations in the IBM / Ponemon study.", 63, "IBM Cost of a Data Breach · 600 breached organizations · July 2025"),
 ("97%", "AI access controls absent", "Among the subset reporting a breach of AI models or applications.", 97, "IBM / Ponemon · AI-breached subset (13% of the study sample) · July 2025")
]
for (i,row) in rows.enumerated() {
 let top = CGFloat(245+i*260)
 color(19,29,41).setFill(); NSBezierPath(roundedRect:NSRect(x:50,y:CGFloat(height)-top-240,width:1500,height:240),xRadius:16,yRadius:16).fill()
 text(row.0,80,top+18,66,i == 0 ? mint : coral)
 text(row.1,290,top+25,31,white)
 text(row.2,290,top+76,23,color(190,201,211))
 text(row.4,290,top+117,20,color(164,179,191))
 let x:CGFloat = 290, y = CGFloat(height)-top-190, w:CGFloat = 1120
 color(42,57,72).setFill(); NSRect(x:x,y:y,width:w,height:14).fill()
 (i == 0 ? mint : coral).setFill(); NSRect(x:x,y:y,width:w*CGFloat(row.3)/100,height:14).fill()
 text("0%",x,top+195,17,color(164,179,191)); text("100%",x+w-45,top+195,17,color(164,179,191))
}
text("Industry context, not MCP-Sentry performance or breach-prevention evidence.",70,1061,24,white)
text("Different samples; percentages must not be added or treated as a time series.",70,1105,22,color(164,179,191))
text("Sources and methodology: github.com/IAbuElRuzz/MCP-Sentry/blob/main/docs/WORKPLACE_EVIDENCE.md",70,1150,18,mint)
NSGraphicsContext.restoreGraphicsState()
try rep.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:CommandLine.arguments[1]))
