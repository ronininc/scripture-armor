# Original pen-stroke drawings after the public-domain MS 408 hand. 16 letters; byte = high letter + low letter.
import math,sys,numpy as np
from shapely.geometry import LineString
from shapely.ops import unary_union
from shapely import affinity
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
def arc(cx,cy,rx,ry,a,b,n=26): return [(cx+rx*math.cos(math.radians(a+(b-a)*i/n)),cy+ry*math.sin(math.radians(a+(b-a)*i/n))) for i in range(n+1)]
def sm(*p):
    p=np.array(p,float);P=np.vstack([2*p[0]-p[1],p,2*p[-1]-p[-2]]);o=[]
    for i in range(1,len(P)-2):
        a,b,c,d=P[i-1:i+3]
        for t in np.linspace(0,1,10,endpoint=False): o.append(tuple(.5*((2*b)+(c-a)*t+(2*a-5*b+4*c-d)*t*t+(3*b-a-3*c+d)*t**3)))
    return o+[tuple(p[-1])]
c=lambda x:arc(x+150,190,120,190,55,300)
plume=lambda x,y:sm((x,y),(x+20,y+150),(x+110,y+215),(x+165,y+150),(x+110,y+100))
leg=lambda x,h=860:sm((x,-10),(x+6,h*.5),(x+22,h))
loop=lambda x,y:sm((x,y),(x+90,y+80),(x+180,y+40),(x+150,y-70),(x+20,y-85))
L={ # name:(advance,strokes)
'o':(320,[arc(160,190,125,185,80,440)]),
'a':(370,[arc(150,185,115,180,50,325),sm((235,360),(225,150),(260,15),(335,60))]),
'c':(290,[c(0)]),
'9':(330,[arc(150,240,110,135,20,380),sm((258,285),(255,60),(190,-150),(50,-230))]),
'8':(330,[sm((160,300),(60,200),(80,30),(180,0),(270,90),(210,220),(90,340),(90,480),(170,540),(245,470),(160,300))]),
'r':(350,[sm((60,370),(80,180),(75,0)),sm((75,60),(130,300),(230,470),(320,420),(265,330))]),
's':(350,[c(0),plume(170,350)]),
'x':(350,[sm((40,330),(120,370),(180,190),(250,10),(330,40)),sm((300,370),(180,190),(50,-10)),sm((300,370),(240,400),(205,330))]),
'n':(470,[sm((45,370),(60,120),(100,10),(170,70)),sm((185,370),(195,120),(240,10),(330,110),(390,330),(330,480),(200,470))]),
'h':(500,[c(0),c(210),sm((110,372),(260,385),(420,365))]),
'H':(500,[c(0),c(210),sm((110,372),(260,385),(420,365)),plume(230,390)]),
'4':(360,[sm((240,450),(40,190),(150,165),(330,185)),sm((240,450),(245,150),(240,-220))]),
'k':(500,[leg(90),leg(270),sm((112,850),(200,760),(290,850)),loop(292,850)]),
't':(540,[leg(150),leg(310),sm((172,850),(80,900),(30,810),(120,740),(330,850)),loop(332,850)]),
'p':(540,[leg(190),sm((60,640),(40,780),(210,860),(400,850)),loop(330,850),sm((200,560),(330,600),(400,740))]),
'f':(500,[leg(150),sm((172,850),(280,900),(400,850),(380,740),(250,720)),sm((40,560),(160,600),(300,560))]),
}
K=list(L)
def ink(st,dx,pen=(30,13),ang=38):
    k=pen[1]/pen[0];g=[]
    for s in st:
        l=affinity.rotate(LineString(s),-ang,origin=(0,0));l=affinity.scale(l,k,1,origin=(0,0)).buffer(pen[1],6)
        g.append(affinity.rotate(affinity.scale(l,1/k,1,origin=(0,0)),ang,origin=(0,0)))
    return affinity.translate(unary_union(g).simplify(1.2),dx,0)
def glyph(shape):
    p=TTGlyphPen(None);from shapely.geometry.polygon import orient
    for poly in (shape.geoms if hasattr(shape,'geoms') else [shape]):
        poly=orient(poly,-1)
        for r in [poly.exterior,*poly.interiors]:
            q=[(round(x),round(y)) for x,y in r.coords[:-1]];p.moveTo(q[0]);[p.lineTo(z) for z in q[1:]];p.closePath()
    return p.glyph()
cps=[*range(0xE000,0xE080),*range(0x10600,0x10640),*range(0x12000,0x12040)]
G={'.notdef':TTGlyphPen(None).glyph()};M={'.notdef':(900,0)};C={}
S=.86;W=960
for i,cp in enumerate(cps):
    a,b=L[K[i>>4]],L[K[i&15]];w=(a[0]+b[0]+30)
    g=unary_union([ink(a[1],0),ink(b[1],a[0]+30)]);f=min(S,(W-60)/w)
    g=affinity.scale(g,f,S,origin=(0,0));g=affinity.translate(g,(W-w*f)/2,0);n='u%05X'%cp
    G[n]=glyph(g);M[n]=(W,round(g.bounds[0]));C[cp]=n
assert len({tuple(map(tuple,G[n].coordinates)) for n in C.values()})==256
fb=FontBuilder(1000,isTTF=True);fb.setupGlyphOrder(list(G));fb.setupCharacterMap(C);fb.setupGlyf(G);fb.setupHorizontalMetrics(M)
fb.setupHorizontalHeader(ascent=950,descent=-260);fb.setupNameTable({'familyName':'Armor Sealed Hand','styleName':'Regular'});fb.setupOS2(sTypoAscender=950,sTypoDescender=-260,usWinAscent=950,usWinDescent=260);fb.setupPost()
fb.font['head'].created=fb.font['head'].modified=3870000000;fb.font.recalcTimestamp=False
fb.font.flavor='woff2';fb.save(sys.argv[1])
