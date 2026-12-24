import AppKit
let base = URL(fileURLWithPath:"build/monitor/Sentinel.iconset")
try FileManager.default.createDirectory(at:base,withIntermediateDirectories:true)
for size in [16,32,128,256,512] {
    for scale in [1,2] {
        let side = CGFloat(size*scale)
        let bitmap = NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:Int(side),pixelsHigh:Int(side),bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep:bitmap)
        let rect = NSRect(x:side*0.095,y:side*0.095,width:side*0.81,height:side*0.81)
        let shape = NSBezierPath(roundedRect:rect,xRadius:side*0.19,yRadius:side*0.19)
        NSGradient(starting:NSColor(srgbRed:0.02,green:0.60,blue:0.54,alpha:1),
                   ending:NSColor(srgbRed:0,green:0.28,blue:0.31,alpha:1))!.draw(in:shape,angle:-90)
        let shield = NSImage(systemSymbolName:"shield.lefthalf.filled",accessibilityDescription:nil)!
            .withSymbolConfiguration(.init(pointSize:side*0.5,weight:.semibold))!
            .withSymbolConfiguration(.init(paletteColors:[.white]))!
        let w = side*0.56*shield.size.width/shield.size.height
        shield.draw(in:NSRect(x:(side-w)/2,y:side*0.22,width:w,height:side*0.56))
        NSGraphicsContext.current = nil
        let name = "icon_\(size)x\(size)" + (scale == 1 ? "" : "@2x") + ".png"
        try bitmap.representation(using:.png,properties:[:])!.write(to:base.appendingPathComponent(name))
    }
}
