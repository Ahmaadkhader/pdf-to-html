<?php

namespace Ahmaadkhader\PdfToHtml\Tests;

/**
 * Real encrypted PDFs used to exercise the standard security handler.
 *
 * These were produced by qpdf (through pikepdf), not by this library, so the
 * decryption tests are checked against ciphertext from an independent
 * implementation rather than against our own idea of the format. Each one
 * contains the single line "Hello Encrypted World".
 *
 * Every file except the locked one has an empty user password, which is the
 * "declares /Encrypt but is not password protected" case: it opens in any
 * viewer without a prompt, yet its content streams are genuinely encrypted.
 *
 * The payloads are deflated and base64 encoded so the suite stays free of
 * committed binaries.
 */
class EncryptedPdfFixture {
  /**
   * RC4 40-bit, revision 2, owner password only.
   */
  public const RC4_40_R2 = 'rVZdiBtVFFb8eQjiH8Wngpdtl2lpJ/fOnb9M2Mm6TXa3Sze7a3bbbtkUnczcbMadzKQzN02yoPXJV6koSMWXoqX+ICj0ofog'
    . '+FKKUIW2IK3iD76IpVJRFEH0zCTZbHeL7kMnEO455/vOOffcc3+G5woTopTWU8MXbrx8OjU8POUfD2yLu4GfRcsREo+hUfiJ'
    . 'UWH80FR+3Gw41Vbocgaa2ZbPwjkrilpB6JiAccZ9O+w0Ym7JpCAfYJ1p5i/zmqkQEOdYWHejCMyRKSqx35SKCAoqz6VGRnAX'
    . 'iTTQlPCE63EWIjzhWZwVmB04LJdLRTxkVj01cvKtdzrnvt7TOWNsm3Gvf3b1i9fSf535+8lTr35+/tTMpY/x5EV6mlx+6ux3'
    . 'z9snr9Qe237PtQf3vjtx+aEPjn116w3t1q/Otfs/unr+yLafX7nMHy4+QX+affz9ezOHXzqb+5H5Ti8KjOLMtF6GBu1rlEHO'
    . 'C50Gw3PWMsNF5rjWvqCNlgiYVUNFGYUeTeFSwGEGiAAqZD5Hcjw9ULMoaIY2i8DJXBjY84wvYVgKhBdYmwNvIgBwJgHDxHEe'
    . 'RKBHSO2resnIa8mgJBuUpBMhfMB1IrSUJFtKHUXgoQkepXVU6fZ5AMTilhcs9130Ui0ybjlgQcaG0JkBv6Sn9Ng6MOoD4z4r'
    . 'YvF08H7mHWfcta1u3WJdCs83KzyWYpU04BsbitzPYkBYLE73e0aSMjSX63fHaLth2SuMowpbdn1T+OWTTwXkOqZwWC2SYiPP'
    . 'au7+1ZDNr84s2KsrtuEIozlgWRCXiW2rIVaT5osQi2xzKF+anhiKAe1su96oQxqoXff8KNs2hYSShXGsxgJKIHzFFBaLc4gH'
    . 'gbfickTTRloSJXkvqoZWncFmWUFSWhPAZehUsyVY9K5DkEyhxnkji3Gr1Uq35HQQLmPJMAxMKKZUBIQYdXxutUU/2iH0eO7i'
    . 'Gs2P0klOaTuoY3cRS2mC+4EKMJ3QTXYnimWrEjS5OTTU89JYF/02N2AAPzJMD0ZZaFanabPQFCbnptFkLYh41y0y0qqaJgLe'
    . 'Wjgo1J3DwQL00h4BTLYYOG61U4A9lKOEaiLJiERfkJSspGWlzB4iZwkZwRuQqYSah3aAw2ML1HXIddQgXIAlzB30V/yg5Y81'
    . 'Gp7bPRjXkXqYEbxhylssgtUoFv+7DPV63FcxLlsI7GYdDoGpgik0m66TrWqSqmuGKtqW5oiSVLVFAp9YpRVZqyhORdcrW10P'
    . 'x17Lo9EMvaTzHBszj8UhI8hFgkQcO1sNwrrFofcH9YhbBJYLjNzlHssl8cY83h14bhwi61n+sim0RYdVrabHBahrgna6tfPc'
    . 'XhETHh74ukNlcW/fxMO1XZlLobv03T1Hg6MITjVTaMUHzaYLhg5Ouv7m2lWmkvRCmcpqWSZSWdYlIYB/EkvPlmVFLRNZL8tU'
    . 'YyKo9TKhYJK1MqXq02NlQuhuuDHi9oR6xV0d+6OAUoArA08CWemQMtXkMiXqThjoR0Cn7agBQo89QCiwUzn/TCJRQsAnbLG7'
    . '5y6X699DZFCB/r0/zy3fsUIH4UNIQv1zHl4RuIQoXFBIoYZiaDo1QJpFuy7uHKqdeP9mzddHHz134cvJzANS6Y8fbpLvt7s3'
    . 'CsPH34PkD6JdH744E7x+5Z+Fb5p/jp1m9n2lR65Pl759+0q5/FvZl968dOL33YMbqB2yaorA3ZIiax/SVFVWURX1dSqBiy6x'
    . '+H2dZFC6UUcUJbNJJ2/mEolu1tGMsUmngbRRp+rSZpymbNRRSV/nj4eW67EweT/Mu6sM5gs1DgJ4KsQXOsJTfjVAtPsUmCqg'
    . 'pRGFqlpGHi8YBSWj5PP5MUkbG9cy+2ToxAlV1XP/j4D3Te+piJLFL6HkcWeFPCk6lWUCL9Hx2YnUvw==';

  /**
   * RC4 128-bit, revision 3, owner password only.
   */
  public const RC4_128_R3 = 'rVZfaBxFGLcPipwiCEItCI6pYVN1b2Znd+9uz+yVy12ujc0lxyVNY7MNbnbnkjV7u+fuXO+SIlYQxCpYxGIR6YOUIih9EF+K'
    . 'D/XJ+lKhLxYKUimFWrD2SYUi1m/37nJpUjQP3YNj5vt+39/55vtmsFIsiVIynRi88NuHnycGB8e8w75lcsf3smgxROIbaDf8'
    . 'xLA4OjNWGNUbdq0VOJwBZbLlsaBihmHLD2wdMPaoZwUrjUi2qsuw38dWxpm3yJd0iWZgX2FB3QlD4Ie6qESKEyoiyF94PTE8'
    . 'jDtQlAJKFZccl7MA4ZJrclZklm+zXC4R8oCZ9cSZ06e2F6+cOnjq8YUnz24/XBr44Nn03YOD5576+tRbX+37+82Tx58++tjP'
    . '+Khxc9v8iUd++fKbZ/669IP1xHeVd4/JP70a8tKNW89ddC6fvpy+ekJLHrz02fV/dgwkd5w7eeNalXl21wqsIs9SXQ812qMo'
    . 'fZ+nVxoMV8xFhsvMdswRv43mCLBVTUUZhR5K4KrPIQJEABUwjyM5Cg/ILPSbgcVCUFIJfGuK8TkMZ4HwNGtzkCv5AM7EYAgc'
    . 'F2AL4iFSe6SuM/KaMyj2BsXuhAjvc+wQzcXOVhOHEGhogkZpnah0bxwAMbnp+os9FV1Xy4ybNnCQtsF0pi9fTSfSEbfPTPeZ'
    . 'I2bIonDwXuYeZtyxzE7eIloCTzUXeLSLSFJfXtuQ5J4XfYHZ8nivZiQpQ3O57rkN7243TGuZcbTAFh1PF25/e15Ajq0LB9Qy'
    . 'KTcKbMnZuxqwqdWJaWt12dJsYXcOpEywy8S22RBrcfGFiIWWPlCojpcGIkA726436uAGatddL8y2dSEWycI6ImMBxRC+rAuz'
    . '5Qrivu8uOxzRpJaUREl+CdUCs87gtiwjKZkSQGVg17JVOPSOQtjpwhLnjSzGrVYr2ZKTfrCIJU3TMKGYUhEQYrjicbMteuFO'
    . 'oSvnzK6JeWEy9ilp+XXszGIpSXDPUBHCCZz4eqJoby74Ta4PDHS1NNZZv0cNMECPDOHBKgvFajctFujCnso42rPkh7yjFmlJ'
    . 'VU0SAW/NHCTq/ubgALpuDwMmW/Ztp7ZShDuUo4SmRJIRSXpaUrKSnFWkF4mcJWQYb0AmYtEClAM0jy2IrkOuE/WDaTjC3H5v'
    . '2fNbXr7RcJ1OZ1wn1MUM4w0hbzEJZqNc/u801OtRXUW4bNG3mnVoAmNFXWg2HTurZTISNSVFtMyULUpSzRIJfCKp1WxTobat'
    . 'KOZWz8O21vxoNAM3rjzbwsxlkckQfJHAEdvK1vygbnKo/X4+ohKB4wImd7jLcrG9vMs7C9eJTGRd01vUhbZos5rZdLkAeY3R'
    . 'did3rtNNYiyH+7ruk1ncvTfRcu1W5hLoAX0PTlG/FUFX04VW1Gg2DRja73S9yzVkyKpiyEoa7TSonDJkWX1+EvYp61C0zhiE'
    . 'KgPwJxk0nTqSM2iKGJSohkzkXTArosKETEX1HGlKG1RS52VYyYCSjxiEKAZVqGAQCXiy/NqBBaCBClVhmYgTESNlBpHToBBu'
    . '1gPSlcv1Zg/pR92b9VPc9GwzsBGeQRSt9XZ4OuAqDCNcQQrVFC2VphqwJ9HQjP9F+Lt84ZOLLx+fvHL17VfuKFc/zfx5K3/u'
    . 'nWvfX3nhzB/g+n40dPbmr/Mfv3/bOaHU3vvo4R+vG0PnJ+Ynmsfy9kMTM3fvbHt0V3/qtANWSxCYJwmy9qGUqsoqqqEeTSUw'
    . '+WKO16NJGpU30oiiaJto8mZZEkW4kUY1somWItImmpqmm3EpdSONSql1NnhgOi4L4jfDlLPKIF5Ise/D8yAa4giPeTUf0c74'
    . 'HyuiueERqozkiaqlCyMkpeWLo4URqaDkwXVltEDzNPf/CHjTdN+HKD78KoofdGbA46RTWdLg+Tk6WUr8Cw==';

  /**
   * RC4 128-bit via crypt filter, revision 4, metadata left in the clear.
   */
  public const RC4_128_R4 = 'nVbLixxFGPeJMKLgQcGDWnRYczAzXVX9HmYmJtmdJJhJln3EhSWE6nrsttvT3fTUZGfXkwe9iIrexIsGEURBL6JgUBER/4Dg'
    . '4yAePIsXQUEQv+55dXaTIO4etvqr7/c9fvXVr3ZhebFbJw2vtvDln1f/qRGEURo+V2u1kNmTmgmmGbLAuILMZbYlB8gef6zt'
    . 'ZRKZp2A7TrdQp1OTiSiAtBLgVC6ZjtJkkWmJWh4PseMLoZRHqG/ZFgm5dGysGKcBDYTFqcV8EoTMgv0O5E/F/0Qu56kYcpkD'
    . 'VAlGXS58RpXnecpzlB962GXUJ4L6nEpLMIlDBkE7lTasShurw1CX3W70zk0bn3FjnpPJlt5GBGOnwA80NN2vtY6PMsZ3pEah'
    . '3IqStvH7518aKBJt41mnh3vZKbkdndnP5er++TW+v8MDYRzv1Fqj5qif9SE2GvXjZNActQ0G9cgmrAuzaaDSRe+0jY3eMtJp'
    . 'Gu9EGtFG0CB1Yh1DKmd9uZvmO4g0XANC5kI1Vxa7k4Dw1Ta2tc6aprm7u9vYtRppvmWSIAhMTE1K6+BRH+wlmo3qyeCIMcFF'
    . 'GzNYMmiUNTV42jejDZM0sDlNtCgHPI+y4tAnwKyS8AYkbADUgo4KIAvToW4bBgJzc3p8beP08jl0ejsd6HFYFDQcp4EN85bp'
    . 'gJubpxuxbFzpDek6LQA0YdAitVfMWodi6taxX8feGrGbxGra5ClsNTFumQc8ayW0HHH5X6AVzwo0zdfgCDvryU6S7iYnsiyO'
    . 'eHlnKqCJT8s80PKtSWBZr3d7Gvr9g8SXoOZiyod9meizi21jOIxEM/B9Qhmx65y5ok6I4nUMP3VlMe5SppTth7c5D8FndWTD'
    . 'PC6HTXBTxrLIMoBayMFCBG+qNO8z+GBzPop5geOCTR3pWHbKfCdiPV7EUZGvGbNkq22M6kIqNoy1AbyW3mLMXRxNSCxx5jzW'
    . 'TZg1J/emWM5uZadWudigFG1jt7i2hWhM7v1EPuyqCqbDRCOCzGciMUCbyCkF9NJUScaqOlce5wZooguakDsW3Z4UETuZjiAK'
    . 'hl8ncJBv0yLWMsvBcSrOK3KQDnMOcYsoXYiCvImG5ylfheI3YQmiYK7JkQZ8B0RzJdWF2uJqYZW63Epd3SjWoK5mNy5GWvJU'
    . 'yJkQBrQig0+8df7d7Tv/eOTaD49tf/j+15/d8fBHD5K7vt168uPvvnnnjWsvv/7ob9d/vv+v0frm3S/+8tMnj7901Oit7b/2'
    . '6vDXe+594IvslSOX7/OMpWOfXn7vhTcvffXB8b/fvvjj99efvvr80Yf2D7PuVUpc8ZBftjzvwK9sn2QDWfJinpHxFalhyipC'
    . 'XxBApjyUbvMoQfV8uiXBq1pMVieGenvpSnESJtykC5lMCqceMi/S+UvhFnQXjC8lPN/L9OwtUSweyDm7q5olguVijqQ+Mi+g'
    . 'luO6ivmeJaVlcS/wuLDCANvw1AnlE5spZtlCBczylSuFTcLAtyXlLjyFjLnKgdQXllCreChRneAi6gqMDiTsd6fdwJ98/rGO'
    . 'WlhRB/uez5XPmfAIsSBU6IvQYVwxQjGmxLbdIMBhIG1CbOwRZouAYBvSc3hdzfVx0ouQa87nKJeqhuH9rOHZD3Idx3KQQjMb'
    . 'gWtR7iRzm48P2agXHLQRy3UP2Wx6KB5xPO+QzbPxYZtHDtl8u2LTOYvi4p8PGIiziUoRndzKNC10oFyvRvsSegaHRbTZcpnN'
    . 'LJc41CJSuHCqCoq2LRvbLgst4nZarqBc+qETCDskgV2Q7mABUyAl9T3idy7NxgkF07kfaJbrkl8KVdcWFpYudGv/Ag==';

  /**
   * AES-128 via crypt filter, revision 4, owner password only.
   */
  public const AES_128_R4 = 'bVV9cFXFFQehMrxBrSNCSwQ3LYHSIbzdvbv37i3PRPLx5CNp0jxEJBPM3rt7kxeSd+N7N+GhhTojZMQkrTMCKunokBrAUsAE'
    . 'nakOwSjgF01HhVZQGqRTGapkAgYL2CF0bz7Ia9N3/3j3nj17Pn7nnN/JKM4LZ6IFRiDjrSutAwEEIHCtqkAoBIKF0uOCexxo'
    . 'SlgCgsW8QiYAGfpYvq5WgmCuOq52K0BWVkDGhH8RpxjIjUvuRd1YHvckCCGMTUkQFsykkBMMbQY1DeuCc82SNoSaIBSZlDLb'
    . 'diDmXKe6YWjEQYhQqhHLsi2INMkxQ5Lb0KAWcUwJsWnoWEInS0XsiiFfxOLUYRblDna4gRyD+t6JbgusUR0jA+pCUm4i20SY'
    . 'WoZpO5YhLM3UNNOm0LQcSxLhcFOjNhU6I7YGhRSG5ihjOpPKV3HcFXW2jIMQRwxBQ+WFhWVSG1LDoAQxE0GKLYqYI6SDDZsa'
    . 'SoNomGHdULkYkEOFg+EwSiWyLKyZnOm6ThiWGrQJRxBKPzOUlQKvlgJvpM7yBquwsrBgpCA3axYskLEKrxJQQkAwHK32VKTB'
    . 'cLVCJ0/arpC+zYSnClQTSP6iL370DzXOpl/mjrMv56ctPxZa2VvuXXx91bfZkVntD9fXTozOuuWt9zLO1rz9xZ0niz+k6ZXX'
    . 'przPSjeOX1n1q9zuzBdf3c+aH2qX09Z07fzwjQcWHPjqySXbF/Rvf7YtNAW2OaXb5uTMczfy49O8pd/vxk/kXUxUPDvz17d3'
    . '7Wj66Eb/Dw/2f5bdt217T/B63yOdd1xrbTp38cL7RWbnsp0Lp25oSO7rubQ7dGl+35LNNQMnGxuP7wAbM5/PjR3JWdN664l3'
    . 'zK+vlT6e3nr0kW+vnph5X0PBwT/l3ffbluWJpQPVa7+cP6FRfH61/a/TBwrWrzX20J8dd2fu/WTSn7+Y/fbLVzrr7s8uL1x8'
    . 'qqO/enXe5PZvnokesi9sPuwe2P/jw4//ZYD9O/B19oz+3eEZVeuX3tjx5YGHal6q/MnLq+Yf6wvDe2Tv5Nn94yakr3+zZn/V'
    . 'C73itNh8IXm2++7LHfsWzm1seafstF7V3dndsqjzxTfn1G7b1Hbh6JNpzz926L3vNqDfPLXqzvrMhrbsLd/bGllac+S2v3/3'
    . 'g/Kr79ZOrTh1Zu6/0j7Y89o/C87cetdrH1xu2so+fXTP8tMHzx369PMVHR/F3a8+qc+O8BZm77/R5szRcna1zGhuhh1rB9Im'
    . 'zb/+0+5LtT1dO1+9Utlx6PYTyQP7eh74uOz+utBt1/qbKk9uuXf6x3+r61m19/yZSck3Fu060rquZmKS/K4pWT7llt5usLes'
    . 'ds6ub55xL78yNbmwcXPmqa6s8fdufzr7pZjfe8OtMtyFJHXI3bqYBxAILouKBCgFdJAfykYacog0RhuY/tfVmCdjXgLoQ5xS'
    . 'KEWU57hJZQWqh5oUMIJ9W8U8rhRHuKdEJty6uK3s+lbCygowhikq7toR6SkDQcVrKgaZ9NT9LDWvJa7nUwNMDSwlLj0lrv83'
    . 'LiPzhBBOGZ0td1ee6G14+t1NA+VTD89uf+Ufx/mGCet/P6Hsj8WRM8m9gRvHps0637d63sVNc2e2LU6n5zq6zj438eFx+Y+e'
    . 'b966++rroGDN5J+nzb3rWE//E9dP4foZzeMbgoVg9a7PthSQ9OKVO380/o4NW6evW50du2fBvLPLxpbCSIm7xABsEIfRtFjK'
    . 'cQ5PyEGwgotldb30ojZPIREfFTQCzqDaqBUztWjhQdQjnhh+W1TnVebX++UJ5rl2Ua2M+UqF6iA/sgKPAqf7ZfArMQJvxOMx'
    . 'weNiVAUzECwCIarrDmeGJqWm2YZp2EKzTEgcwYXDEOEO1xQ5m1xjji4FQZbJiMS22iT+1nCo8lGUD0I+SYNMBH2rJap3lMOa'
    . '8Ejk6i8++vEgCBkCK77VsEUgwSZCFEtL2IIQE3FDCAYhRoTopgktf40hAg3EiVAsT5R7W7F08MEhpyuUr1HsknHpBCBAMABv'
    . '/oCuFhoFDrgpQ2ouBk9iozIGx8iIhv5XplaPMUaGNH2MDDM2RkYMPEZGoTZWZqTIvDiPVvuLTxV/ScxxAR4eS9f1iWDwPRJ9'
    . 'TKqclUIeKA3pnHBNV5BqSApdVdXR1KLTFNI6tzSkZ4V0gW2pFrYpiIVMoja3WsNqATMpMTMQy1IkkB+z4+tqPWCO9HjC43Fv'
    . 'EF/EmBnIyMgvCgf+Aw==';

  /**
   * AES-256, revision 6, owner password only.
   */
  public const AES_256_R6 = 'bVYLcJRXFY4Up7INU14ij0Z+HhGpxP3v+14mBkk2CSJMYkLCo9Lhvv40sNlNd/+kxAIVbNMWtMojRagFUbBUkKFInanDw06p'
    . 'toVEgUJFS1uGAh1aKdrOOEOF9v6BhNW4u/Pvveeee+453zn3O39hdaKiCHydxQoP/fsX12PA8720WhQrLvbi5UtCm8o2plNZ'
    . 'L5pOS5SWdw9KZdbW20y04sXd1hzNmbbVJj3ulZREv/gsG0ojQ+khZ7bGi1fLBpv18I3J7LZm68XL3HIy3eDUYzZloqNhjgtl'
    . 'GStDZzchQ+sVY6ahT4A0GkGMLFLKMmIRZEoqqSkn0jIrfSyIZtTnQilpsM8UYZAQBAA3RCItAo2lBVZZ5bvtTLgHQVxKEXmc'
    . 'NjfOQoEwREhJhWGKA6wE8X3mC+POo8wqzhliCvqMM6sDoJxlCaFmEFGLlYbQGEiBVgRZSgwmXHEsKQ+45cKg7rOqM2nTom3G'
    . 'K2YYSBAYgZSB1iecWkO0lJj62E0RDIxSPpQaSW0JFSIIBPM1BkZJiDiChrsJBdhY4qtAIOtDoA0zyDAQaKRKcuBFOfDWtqiw'
    . 'OwtzZ83sSUhvzuIzbaohvM8jGHvxisZk6DyNVyQdOgmr08ZGNrOhS1BTrGy9t22DOHEoOfnA6h8OSARYxfMemFIWtD+2/6Q8'
    . 'vVe2rmoft2btpJaXr67MG/3RrpX7dtQ8/czte7b3377gmYl7Wt/93Olxg+uOjR1g0rh994tzC06ogmG/n9BS9J+pT365of3M'
    . 'jrfqW85O6Pfc74YNW/iul3lt/fImOBnt2Pb4jEfHh0U71pwe0bFyr385f/jQMYveuD50RmFp7HxeWfWkD46P2/udlx5cVDD8'
    . 'w47KK2uO/HZxx7b5J+epDzqf/PHEv2d+dZUvH3294PU38l9oGDV9YeK5tV1n7x8Pjx65u/ILD62e/I3wXPOdBQNrm++vNuPz'
    . 'j86rVeOTdYvvgk9vufYwGrO0dsqDF5997dV18YPPXz35/qfv37HqXCWn9Nhfrz0xbsiGR498tbM9O/pLl/+5Zl/H2Jf1kcfb'
    . 'm987cmVPum3I0Y87k7NW3nmY/uStPYfqb9t86WznphNFlXd9ZeqoZV3P7j9ete7V/L9VbU7sXTDYDBu0dOQn18tXLZ09sr2S'
    . 'rf3apfGvZ1ZMPVy2NfvTtg8H9dulD047u3zGb3ZvAHfvbBo8ekr/jn0Fiad2Tl8x5L2OZTsuVI04OXl66gcTQNO/2Kd/qHt7'
    . 'czIVDtz161ObXvlHl570cWL2DNn1/aaNLTPhpk8OlK4/s7v9zOqNV/PyB67r2loAB82b/cKkn43ZOcdP13VWBdv297t8KjOv'
    . 'YQKWb9bkFw+trFQPfP58dunzVcs7pZnzdn9U/83k4INtg8ve2V1TZL54GO0f0Fxy74AxO3lUezdL5WYV4txLnm5JhR7w4t9u'
    . 'NFnvHo9088OCnoK8QRq3Cpj819aUY54w69EbnDLLmkZZml7irPjuSwTxOIaRrWqZcYo93FNjs+mWjLY3mK3CWfHYTYrKpHWt'
    . 'DZ2BuGNG54NdErr9EZvVpMOIGvxcx3L8ojl+/b/r0nOfAIA5V2f+tVHruroK7/jR2C3Dt45ZmHflLxPn/vL8iJX3PvLwqoMH'
    . 'trYda12xZeQfT06aNuDCrje/e+piYuOL/c+NfefA8Qunll145LYJlQsubW2ITRsC/jx1yakn9su12UEfDdl7+KmXlt0+50/X'
    . 'N+zb5NvqhumLRs5f/MrFjXk/3943FSzH7xrmyDvC4VZYPGc5Yv5usOLTbbLVho1a5pBIhAroAadb7ZYVkZu0im7Ua0NzczSt'
    . 'JbyvvDVKTzyR1lXNNhUpzXIL5bX1qBc4BHv6Sg+8taFMGZkxvSqQUC9e5TqF9B0DO9p2RKwcvTNhidAGBpRhqQPH4EZIX3CK'
    . 'XWfQWEhOhRY4sEAQ6dqK6wrUrRqfG0f9xlG9hc4C9w2wkiHrfKhyzVBrZI0hFGOtmHAtAkFLfYopkshg6xZdj4nO5QQZ6eg6'
    . '4MRiKhAlgWYMR03AKwI+5G5gM02uHH2ifASo2yiotUA7PgcBEUoGXLEAyKgOXbW70JsqejB0f5lbkzqvmAQSBghwFEiEpUJM'
    . 'WwiMYS5IKilWlgLXYJSwkHOtQAA1ZlA6jBCGwmpt/Chq6ZynRDAeACucxwICZBTD3HdO1LnwGceMU0WwiwlCKBExruERFQXJ'
    . 'fKJdpTs4nGEgmOVEO0XGjHWhU9fFAXRm6t1tv1UlSzI2iPke8GN+78ejrncTL/B6ZcAxQPdKqlcGMO0jw4L9rwwAjPrIoA/7'
    . 'yBDBfWTuHaGvjIo+MopyZGFGNiajFu/K/FupIO3BmwSUTkeU1z2ubfyedTE7hYR3TzGVWCIKCETAGmoRChClGGEfU5dJQEuK'
    . 'qYHackWEwQoI7F49NPFNILl1+WSAlzi6K0/pTFtz6Ime25wNZSbsxhcCLmKFheVVFbHPAA==';

  /**
   * AES-256, revision 6, protected by a real user password.
   */
  public const AES_256_R6_LOCKED = 'bVYNcJTFGaYDhpAZMOAoBpH5LGaIINz+7341jYT8FCSBmMihUBp3v90vXAx3cPclDaS1FhwHUCqF/lCmlB9roQzTDkqRAQ2g'
    . 'I9TghNIKDT+2qU0VFaSMkZQpmO6XkOTa9O5mbvfdd99999l3n2dzK4pLp8JpPCv3cNeOL7OgA5yEqs3Kz3ciJY2BiadiiXjK'
    . 'CbuFxTNKehozZMpETTIccSJ2appnmWkwdY5wCgrCX6TcBFLLQDrYhq10IhWyxqQc0tt5bPlS40SK7HBdosa6Z5m4DpdGaSkU'
    . 'JY0MbNxiGRgnXyhOgKeBQgQASrGHgAt9gzRELqGaI48YAKnyka809ozPERIIKs6xYERJwDn1FXR9jSgFDHvAMEw8CHwPUsFZ'
    . 'mHFC966FOYBaKpfaeQb4wnOZEEK6knjaxsOQMkMhwsZjxCOQMJ9QRjj1gGCMM4A0gVRDgBG2K0nqYU19Q13AtVFSa7tWRTKh'
    . '6z2TdPI96wyEMchViHGDpMA+8ZntaMAhUhIiHyqPG0IR4YBLj2IlFNLKBb6LrR/jWiujbbqYMISggNIXPsFaAR+5BWnw4jR4'
    . 'q+pV0HMKj5eX9R1I/5lFyky8JljsUEKcSGmsLrCZRkrrLDrFxktoE8ZMBfaAlmR1X526sy3j9GcvR6c2tzz8WsaCkpoFn3bd'
    . 'WPvOSDUmlny35Y4bP11VlH0jVfuVhi/O3fW56Hjx3bzb5zRWb33nwserxm3MvXTX96o/iC/Z8a8NIz9ebX703tDpXee3jS/a'
    . 'njG9BD4NKismtuwZe+zKitqb2bvrX/vlM48f2Jjkmx+Lfrh67diKhXmxqqMffu3Q3d/850fXTk0fP0rOOXiu4Ku/2XvpeBcf'
    . '0n2tft3Xq8Wkiq1rXuk8f3bMteI9L/1p2Zghw37+1zNDH8k4PLq76c6jVfu7R7RPuueN25fxU00t82rvPLqv+OkNV2tzvnWV'
    . 'niFB88W1D1ZXP5q3alJWx43okeaO9s4yv5A3bdu6IHZPWd7xmuWw88yIg3taC8//5YU3Jx7ftOP6r2fu/mDMrr0TNj9xddW0'
    . 'y1MyD49861cn3kIPTfhu7Yud9y5+lSx64Ad/K39yQuH3H1h5YOrNETOn6Nvm/3hO2+xZdHvZuEMPXTXnLlyfMPLNxou1s94o'
    . 'fm/fycnHvoyuodNXH2q9fPCRJ0ZlZ2dP++H2RVNeWT+/beycLdmjlo6iZ8mBIRPHPXz380c2HRmHoVGZp9rnHT3ZenlWx8VP'
    . 'YPeFzrGdOi+ZufK233/y/r7RqZ1tW+4l75fH1rTKhqXO0MIN7Svrmn+2a+fFDXsq3+7af99Ln16f/O/g0Z/Urbux7bOn1gd/'
    . 'CDq3fCezY1hTnjvjWM45xjOf+e3rVTe95k3rcqdcw7H2yZ8vm3/i/rYrz9YUHjn+0c5v56L7Ms+Xl7yc/5QT1t6tUrlVhST9'
    . 'kifq44EDncjsmE45Cx3aww+L+gqylzQGCpj+19S4ZZ4g5bBeTik3OiZnJBptFGC/1KWOICiMVSGT1rGPeypNKlGf9Ewvs5Xa'
    . 'KA6/RVHJhFdlAhsgYpnR5mAaAzs/ZLPKRBBSA0hPLC0vlpbX/7suffcJQpR2dTKWnB3tXmsa7sRyfnH5bHxYQfP4Se2XNz8b'
    . 'm3z41ZR88LS4f3fXyTl/3rhe7BVVd+x+/rknnfGnc7qjOfO/WPPHDnVpV+Hr06MLKuMZs1ubRw3bVbJr7um8hrc3nY+2nPjG'
    . '8H/I4SvE34uOqE3O755rvUKi+5sGHwVPy7uSW/IOcRjYlkgbDpm/B6zITFPXYIKYJ9NIJEQF9oHT4zYQxU0/tNIe1KsCfatV'
    . 'WB8sLmkIjydSnPDmLjXx0KncDpRURXE/cBj16UofvFWBjGuZ1P0uiDInMtcqBddEU+YRhgVQGLqacCsRlj59S+GYKcuxPjBa'
    . 'eB609A04cQGxnE4VxQJjIXzPF9hysbbs6SvfzgQ+9KByiSs04zaHuVYMmYuokApQ7StKPEYFoj6QShhL0gpTjhHwpBEEaOO5'
    . 'Wns2nR51kowp4cNQBJypECBhGya5xJYjZRxhlyhPcgmg8G2K2mqYZsCVSkoQ1qGtdrv1JaV9GNq/5EBnnpNvsEsxJFBKzYhW'
    . 'wrPyZ/fIPSUAZMZX3LPZevZqYMOxgRYOZbeHNaZhQwruetRqqTAutxqLfG33D3xlrJYJYcK859ntU4QZNsT3XCkxoFy7CmPt'
    . 'Gg450BxYKF2itQVaEQMRtIoM7HpWzXyhoCJhmKi97QNV0pg0fhZwIMgC/R+HWaWnju/026BlgJ6ReL/N6u8gG3H5/9ogJHiQ'
    . 'DQE0yIYpGWSz2xlsY+4gG8NptiApY3WhxNsynxX3Ew66RUCJREh5Pe2q2Apj92wdip2F+UwSW6DQYguNZgZjHzNmVR0QJm0l'
    . 's4J8ppFnhKK2qO1jhihqnwNA+zJ8QAgORYGlu5K4l1y+NHDcvtucCmQy6MHXPg7crNzckrmlWf8B';

  /**
   * Writes one of the fixtures to a temporary file.
   *
   * @param string $payload
   *   One of this class's constants.
   *
   * @return string
   *   Path to the temporary PDF file.
   */
  public static function writeTempPdf(string $payload): string {
    $path = tempnam(sys_get_temp_dir(), 'pdf2html_enc_') . '.pdf';
    file_put_contents($path, (string) gzinflate((string) base64_decode($payload)));
    return $path;
  }

}
