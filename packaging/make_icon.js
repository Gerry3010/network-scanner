// Zeichnet das App-Icon (Radar-Motiv) als PNG.
//
//   osascript -l JavaScript make_icon.js <ausgabe.png>
//
// AppKit wird ueber die ObjC-Bridge angesprochen; parameterlose Methoden sind
// in JXA Properties (img.lockFocus, nicht img.lockFocus()).

ObjC.import('AppKit');

function rgba(r, g, b, a) {
    return $.NSColor.colorWithCalibratedRedGreenBlueAlpha(r, g, b, a);
}

function run(argv) {
    if (argv.length !== 1) {
        throw new Error('Usage: make_icon.js <ausgabe.png>');
    }

    var size = 1024;
    var img = $.NSImage.alloc.initWithSize($.NSMakeSize(size, size));
    img.lockFocus;

    var rect = $.NSMakeRect(0, 0, size, size);

    // Abgerundeter Hintergrund mit vertikalem Verlauf
    var bg = $.NSBezierPath.bezierPathWithRoundedRectXRadiusYRadius(rect, 224, 224);
    bg.addClip;
    $.NSGradient.alloc.initWithStartingColorEndingColor(
        rgba(0.08, 0.12, 0.19, 1.0),
        rgba(0.02, 0.03, 0.06, 1.0)
    ).drawInRectAngle(rect, 270);

    // Konzentrische Radar-Ringe, nach aussen ausblendend
    var cx = size / 2;
    var cy = size / 2;
    var rings = [130, 230, 330, 430];
    for (var i = 0; i < rings.length; i++) {
        var r = rings[i];
        var ring = $.NSBezierPath.bezierPathWithOvalInRect(
            $.NSMakeRect(cx - r, cy - r, r * 2, r * 2)
        );
        ring.lineWidth = 14;
        rgba(0.35, 0.85, 0.75, 0.75 - i * 0.15).set;
        ring.stroke;
    }

    // Radar-Keil als angedeuteter Sweep
    var wedge = $.NSBezierPath.bezierPath;
    wedge.moveToPoint($.NSMakePoint(cx, cy));
    wedge.appendBezierPathWithArcWithCenterRadiusStartAngleEndAngle(
        $.NSMakePoint(cx, cy), 430, 28, 78
    );
    wedge.closePath;
    rgba(0.35, 0.85, 0.75, 0.28).set;
    wedge.fill;

    // Gefundener Host als leuchtender Punkt
    var dot = 42;
    var dx = cx + 250;
    var dy = cy + 170;
    rgba(0.45, 0.95, 0.85, 0.30).set;
    $.NSBezierPath.bezierPathWithOvalInRect(
        $.NSMakeRect(dx - dot * 1.9, dy - dot * 1.9, dot * 3.8, dot * 3.8)
    ).fill;
    rgba(0.55, 1.0, 0.90, 1.0).set;
    $.NSBezierPath.bezierPathWithOvalInRect(
        $.NSMakeRect(dx - dot, dy - dot, dot * 2, dot * 2)
    ).fill;

    // Zentrum
    rgba(0.88, 0.97, 0.96, 1.0).set;
    $.NSBezierPath.bezierPathWithOvalInRect(
        $.NSMakeRect(cx - 34, cy - 34, 68, 68)
    ).fill;

    img.unlockFocus;

    var rep = $.NSBitmapImageRep.imageRepWithData(img.TIFFRepresentation);
    // 4 == NSBitmapImageFileTypePNG
    var png = rep.representationUsingTypeProperties(4, $.NSDictionary.dictionary);
    if (!png.writeToFileAtomically($(argv[0]), true)) {
        throw new Error('PNG konnte nicht geschrieben werden: ' + argv[0]);
    }
    return argv[0];
}
