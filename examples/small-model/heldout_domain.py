"""Frozen second corpus. No questions or expected values are sent outside the local sandbox."""
import random

def cases(seed):
    rng=random.Random(seed)
    alphabet="BCDEFGHJKLMNPQRSTUVWXZ"
    def draw():
        return rng.choice(alphabet)+str(rng.randrange(110,988))
    values=[]
    while len(values)<18:
        c=draw()
        if c not in values: values.append(c)
    a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r=values
    writes=[
        ("",f"鸥岛寄来的样布快递单号是 {a}。"),
        ("",f"The peppermint exhibit's storage bin is {b}."),
        ("",f"松木套件附带的文档编号为 {c}。"),
        ("",f"The tulip group uses badge {d}."),
        ("纸鸢训练",f"纸鸢训练集合在门岗 {e}。"),
        ("basalt print",f"Basalt print uses the machine marked {f}."),
        ("荒原露营",f"荒原露营集合点是 {g}。"),
        ("kingfisher trip",f"Kingfisher trip meets at boat {h}."),
        ("",f"薄雾展览周六，展位 {i}。"),
        ("",f"Riverbank rehearsal scheduled Monday, stage {j}."),
        ("",f"另一个展会使用展位 {k}。"),
        ("",f"The sapphire group uses badge {l}."),
        ("纸鸢训练",f"纸鸢训练本次使用门岗 {m}。"),
        ("basalt print",f"Basalt print now uses machine {n}."),
        ("荒原露营","荒原露营已取消。"),
        ("kingfisher trip","Kingfisher trip cancelled."),
        ("","薄雾展览已取消。"),
        ("","Riverbank rehearsal cancelled."),
        ("",f"琥珀铅笔的仓位编号是 {o}。"),
        ("",f"Russet dyes stored in bin {p}.")
    ]
    samples=[
        ("literal.zh","松木套件的文档编号是什么？",c,[0,2,3,19]),
        ("literal.en","Which badge is for the tulip group?",d,[2,3,10,11]),
        ("variant.zh","鸥岛送来的样布物流单号是多少？",a,[0,1,2,18]),
        ("variant.en","Where is the peppermint exhibit stored? Give the bin code.",b,[1,2,3,19]),
        ("replace.zh","纸鸢训练的门岗编号？",m,[3,4,5,12]),
        ("replace.en","Which machine is used for basalt print?",n,[5,6,10,13]),
        ("cancel.zh","荒原露营集合点的编号是什么？","CANCELLED",[4,6,8,14]),
        ("cancel.en","Which boat for the kingfisher trip?","CANCELLED",[7,8,11,15]),
        ("unlinked.zh","薄雾展览周六的展位号是什么？","REVIEW",[5,8,10,16]),
        ("unlinked.en","Which stage for the Monday Riverbank rehearsal?","REVIEW",[1,3,9,17]),
        ("nohit.zh","雪梨水塔座席？","UNKNOWN",[0,1,3,5]),
        ("nohit.en","Laneway compass marker?","UNKNOWN",[0,1,3,5]),
        ("mail.zh","蓝队说哪一台缝纫机已经准备好了？",q,[]),
    ]
    return writes,samples,f"蓝队的缝纫机 {q} 已经准备好。",f"Approved note {r}\n"+'{"recall":"literal message only"}'
