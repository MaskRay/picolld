#ifdef GET_SUPPORTED_EXTENSIONS
#undef GET_SUPPORTED_EXTENSIONS

static const RISCVSupportedExtension SupportedExtensions[] = {
    {1 /*a*/, {2, 1}},
    {3 /*b*/, {1, 0}},
    {5 /*c*/, {2, 0}},
    {7 /*d*/, {2, 2}},
    {9 /*e*/, {2, 0}},
    {11 /*f*/, {2, 2}},
    {13 /*h*/, {1, 0}},
    {15 /*i*/, {2, 1}},
    {17 /*m*/, {2, 0}},
    {19 /*q*/, {2, 2}},
    {21 /*sdext*/, {1, 0}},
    {27 /*sdtrig*/, {1, 0}},
    {34 /*sha*/, {1, 0}},
    {38 /*shcounterenw*/, {1, 0}},
    {51 /*shgatpa*/, {1, 0}},
    {59 /*shlcofideleg*/, {1, 0}},
    {72 /*shtvala*/, {1, 0}},
    {80 /*shvsatpa*/, {1, 0}},
    {89 /*shvstvala*/, {1, 0}},
    {99 /*shvstvecd*/, {1, 0}},
    {109 /*smaia*/, {1, 0}},
    {115 /*smcdeleg*/, {1, 0}},
    {124 /*smcntrpmf*/, {1, 0}},
    {134 /*smcsrind*/, {1, 0}},
    {143 /*smctr*/, {1, 0}},
    {149 /*smdbltrp*/, {1, 0}},
    {158 /*smepmp*/, {1, 0}},
    {165 /*smmpm*/, {1, 0}},
    {171 /*smnpm*/, {1, 0}},
    {177 /*smpmpdeleg*/, {1, 0}},
    {188 /*smrnmi*/, {1, 0}},
    {195 /*smstateen*/, {1, 0}},
    {205 /*ssaia*/, {1, 0}},
    {211 /*ssccfg*/, {1, 0}},
    {218 /*ssccptr*/, {1, 0}},
    {226 /*sscofpmf*/, {1, 0}},
    {235 /*sscounterenw*/, {1, 0}},
    {248 /*sscsrind*/, {1, 0}},
    {257 /*ssctr*/, {1, 0}},
    {263 /*ssdbltrp*/, {1, 0}},
    {272 /*ssnpm*/, {1, 0}},
    {278 /*sspm*/, {1, 0}},
    {283 /*sspmp*/, {1, 0}},
    {289 /*sspmpen*/, {1, 0}},
    {297 /*ssqosid*/, {1, 0}},
    {305 /*ssstateen*/, {1, 0}},
    {315 /*ssstrict*/, {1, 0}},
    {324 /*sstc*/, {1, 0}},
    {329 /*sstvala*/, {1, 0}},
    {337 /*sstvecd*/, {1, 0}},
    {345 /*ssu64xl*/, {1, 0}},
    {353 /*supm*/, {1, 0}},
    {358 /*svade*/, {1, 0}},
    {364 /*svadu*/, {1, 0}},
    {370 /*svbare*/, {1, 0}},
    {377 /*svinval*/, {1, 0}},
    {385 /*svnapot*/, {1, 0}},
    {393 /*svpbmt*/, {1, 0}},
    {400 /*svrsw60t59b*/, {1, 0}},
    {412 /*svvptc*/, {1, 0}},
    {419 /*v*/, {1, 0}},
    {421 /*xaifet*/, {1, 0}},
    {428 /*xandesbfhcvt*/, {5, 0}},
    {441 /*xandesperf*/, {5, 0}},
    {452 /*xandesvbfhcvt*/, {5, 0}},
    {466 /*xandesvdot*/, {5, 0}},
    {477 /*xandesvpackfph*/, {5, 0}},
    {492 /*xandesvsinth*/, {5, 0}},
    {505 /*xandesvsintload*/, {5, 0}},
    {521 /*xcheriot*/, {1, 0}},
    {530 /*xcvalu*/, {1, 0}},
    {537 /*xcvbi*/, {1, 0}},
    {543 /*xcvbitmanip*/, {1, 0}},
    {555 /*xcvelw*/, {1, 0}},
    {562 /*xcvmac*/, {1, 0}},
    {569 /*xcvmem*/, {1, 0}},
    {576 /*xcvsimd*/, {1, 0}},
    {584 /*xmipscbop*/, {1, 0}},
    {594 /*xmipscmov*/, {1, 0}},
    {604 /*xmipsexectl*/, {1, 0}},
    {616 /*xmipslsp*/, {1, 0}},
    {625 /*xqccmp*/, {0, 3}},
    {632 /*xqci*/, {0, 13}},
    {637 /*xqcia*/, {0, 7}},
    {643 /*xqciac*/, {0, 3}},
    {650 /*xqcibi*/, {0, 2}},
    {657 /*xqcibm*/, {0, 8}},
    {664 /*xqcicli*/, {0, 3}},
    {672 /*xqcicm*/, {0, 2}},
    {679 /*xqcics*/, {0, 2}},
    {686 /*xqcicsr*/, {0, 4}},
    {694 /*xqciint*/, {0, 10}},
    {702 /*xqciio*/, {0, 1}},
    {709 /*xqcilb*/, {0, 2}},
    {716 /*xqcili*/, {0, 2}},
    {723 /*xqcilia*/, {0, 2}},
    {731 /*xqcilo*/, {0, 3}},
    {738 /*xqcilsm*/, {0, 6}},
    {746 /*xqcisim*/, {0, 2}},
    {754 /*xqcisls*/, {0, 2}},
    {762 /*xqcisync*/, {0, 3}},
    {771 /*xsfcease*/, {1, 0}},
    {780 /*xsfmm128t*/, {0, 6}},
    {790 /*xsfmm16t*/, {0, 6}},
    {799 /*xsfmm32a*/, {0, 6}},
    {808 /*xsfmm32a16f*/, {0, 6}},
    {820 /*xsfmm32a32f*/, {0, 6}},
    {832 /*xsfmm32a8f*/, {0, 6}},
    {843 /*xsfmm32a8i*/, {0, 6}},
    {854 /*xsfmm32t*/, {0, 6}},
    {863 /*xsfmm64a64f*/, {0, 6}},
    {875 /*xsfmm64t*/, {0, 6}},
    {884 /*xsfmmbase*/, {0, 6}},
    {894 /*xsfvcp*/, {1, 0}},
    {901 /*xsfvfbfexp16e*/, {0, 5}},
    {915 /*xsfvfexp16e*/, {0, 5}},
    {927 /*xsfvfexp32e*/, {0, 5}},
    {939 /*xsfvfexpa*/, {0, 2}},
    {949 /*xsfvfexpa64e*/, {0, 2}},
    {962 /*xsfvfnrclipxfqf*/, {1, 0}},
    {978 /*xsfvfofp4min*/, {0, 1}},
    {991 /*xsfvfwmaccqqq*/, {1, 0}},
    {1005 /*xsfvqmaccdod*/, {1, 0}},
    {1018 /*xsfvqmaccqoq*/, {1, 0}},
    {1031 /*xsifivecdiscarddlone*/, {1, 0}},
    {1052 /*xsifivecflushdlone*/, {1, 0}},
    {1071 /*xsmtvdot*/, {1, 0}},
    {1080 /*xsmtvdotii*/, {1, 0}},
    {1091 /*xtheadba*/, {1, 0}},
    {1100 /*xtheadbb*/, {1, 0}},
    {1109 /*xtheadbs*/, {1, 0}},
    {1118 /*xtheadcmo*/, {1, 0}},
    {1128 /*xtheadcondmov*/, {1, 0}},
    {1142 /*xtheadfmemidx*/, {1, 0}},
    {1156 /*xtheadmac*/, {1, 0}},
    {1166 /*xtheadmemidx*/, {1, 0}},
    {1179 /*xtheadmempair*/, {1, 0}},
    {1193 /*xtheadsync*/, {1, 0}},
    {1204 /*xtheadvdot*/, {1, 0}},
    {1215 /*xwchc*/, {2, 2}},
    {1221 /*za128rs*/, {1, 0}},
    {1229 /*za64rs*/, {1, 0}},
    {1236 /*zaamo*/, {1, 0}},
    {1242 /*zabha*/, {1, 0}},
    {1248 /*zacas*/, {1, 0}},
    {1254 /*zalasr*/, {1, 0}},
    {1261 /*zalrsc*/, {1, 0}},
    {1268 /*zama16b*/, {1, 0}},
    {1276 /*zawrs*/, {1, 0}},
    {1282 /*zba*/, {1, 0}},
    {1286 /*zbb*/, {1, 0}},
    {1290 /*zbc*/, {1, 0}},
    {1294 /*zbkb*/, {1, 0}},
    {1299 /*zbkc*/, {1, 0}},
    {1304 /*zbkx*/, {1, 0}},
    {1309 /*zbs*/, {1, 0}},
    {1313 /*zca*/, {1, 0}},
    {1317 /*zcb*/, {1, 0}},
    {1321 /*zcd*/, {1, 0}},
    {1325 /*zce*/, {1, 0}},
    {1329 /*zcf*/, {1, 0}},
    {1333 /*zclsd*/, {1, 0}},
    {1339 /*zcmop*/, {1, 0}},
    {1345 /*zcmp*/, {1, 0}},
    {1350 /*zcmt*/, {1, 0}},
    {1355 /*zdinx*/, {1, 0}},
    {1361 /*zfa*/, {1, 0}},
    {1365 /*zfbfmin*/, {1, 0}},
    {1373 /*zfh*/, {1, 0}},
    {1377 /*zfhmin*/, {1, 0}},
    {1384 /*zfinx*/, {1, 0}},
    {1390 /*zhinx*/, {1, 0}},
    {1396 /*zhinxmin*/, {1, 0}},
    {1405 /*zic64b*/, {1, 0}},
    {1412 /*zicbom*/, {1, 0}},
    {1419 /*zicbop*/, {1, 0}},
    {1426 /*zicboz*/, {1, 0}},
    {1433 /*ziccamoa*/, {1, 0}},
    {1442 /*ziccamoc*/, {1, 0}},
    {1451 /*ziccid*/, {1, 0}},
    {1458 /*ziccif*/, {1, 0}},
    {1465 /*zicclsm*/, {1, 0}},
    {1473 /*ziccrse*/, {1, 0}},
    {1481 /*zicfiss*/, {1, 0}},
    {1489 /*zicntr*/, {2, 0}},
    {1496 /*zicond*/, {1, 0}},
    {1503 /*zicsr*/, {2, 0}},
    {1509 /*zifencei*/, {2, 0}},
    {1518 /*zihintntl*/, {1, 0}},
    {1528 /*zihintpause*/, {2, 0}},
    {1540 /*zihpm*/, {2, 0}},
    {1546 /*zilsd*/, {1, 0}},
    {1552 /*zimop*/, {1, 0}},
    {1558 /*zk*/, {1, 0}},
    {1561 /*zkn*/, {1, 0}},
    {1565 /*zknd*/, {1, 0}},
    {1570 /*zkne*/, {1, 0}},
    {1575 /*zknh*/, {1, 0}},
    {1580 /*zkr*/, {1, 0}},
    {1584 /*zks*/, {1, 0}},
    {1588 /*zksed*/, {1, 0}},
    {1594 /*zksh*/, {1, 0}},
    {1599 /*zkt*/, {1, 0}},
    {1603 /*zmmul*/, {1, 0}},
    {1609 /*ztso*/, {1, 0}},
    {1614 /*zvbb*/, {1, 0}},
    {1619 /*zvbc*/, {1, 0}},
    {1624 /*zve32f*/, {1, 0}},
    {1631 /*zve32x*/, {1, 0}},
    {1638 /*zve64d*/, {1, 0}},
    {1645 /*zve64f*/, {1, 0}},
    {1652 /*zve64x*/, {1, 0}},
    {1659 /*zvfbfmin*/, {1, 0}},
    {1668 /*zvfbfwma*/, {1, 0}},
    {1677 /*zvfh*/, {1, 0}},
    {1682 /*zvfhmin*/, {1, 0}},
    {1690 /*zvkb*/, {1, 0}},
    {1695 /*zvkg*/, {1, 0}},
    {1700 /*zvkn*/, {1, 0}},
    {1705 /*zvknc*/, {1, 0}},
    {1711 /*zvkned*/, {1, 0}},
    {1718 /*zvkng*/, {1, 0}},
    {1724 /*zvknha*/, {1, 0}},
    {1731 /*zvknhb*/, {1, 0}},
    {1738 /*zvks*/, {1, 0}},
    {1743 /*zvksc*/, {1, 0}},
    {1749 /*zvksed*/, {1, 0}},
    {1756 /*zvksg*/, {1, 0}},
    {1762 /*zvksh*/, {1, 0}},
    {1768 /*zvkt*/, {1, 0}},
    {1773 /*zvl1024b*/, {1, 0}},
    {1782 /*zvl128b*/, {1, 0}},
    {1790 /*zvl16384b*/, {1, 0}},
    {1800 /*zvl2048b*/, {1, 0}},
    {1809 /*zvl256b*/, {1, 0}},
    {1817 /*zvl32768b*/, {1, 0}},
    {1827 /*zvl32b*/, {1, 0}},
    {1834 /*zvl4096b*/, {1, 0}},
    {1843 /*zvl512b*/, {1, 0}},
    {1851 /*zvl64b*/, {1, 0}},
    {1858 /*zvl65536b*/, {1, 0}},
    {1868 /*zvl8192b*/, {1, 0}},
};
static const RISCVSupportedExtension SupportedExperimentalExtensions[] = {
    {1877 /*p*/, {0, 21}},
    {1879 /*smcsps*/, {0, 20}},
    {1886 /*smehv*/, {0, 20}},
    {1892 /*smidctrl*/, {0, 20}},
    {1901 /*smijt*/, {0, 20}},
    {1907 /*smip*/, {0, 20}},
    {1912 /*smnip*/, {0, 20}},
    {1918 /*smpmpmt*/, {0, 6}},
    {1926 /*sscsps*/, {0, 20}},
    {1933 /*ssehv*/, {0, 20}},
    {1939 /*ssidctrl*/, {0, 20}},
    {1948 /*ssijt*/, {0, 20}},
    {1954 /*ssip*/, {0, 20}},
    {1959 /*ssnip*/, {0, 20}},
    {1965 /*svukte*/, {1, 0}},
    {1972 /*xqccmi*/, {0, 2}},
    {1979 /*xqccmt*/, {0, 1}},
    {1986 /*xsfmclic*/, {0, 1}},
    {1995 /*xsfsclic*/, {0, 1}},
    {2004 /*y*/, {0, 910}},
    {2006 /*zibi*/, {0, 1}},
    {2011 /*zicfilp*/, {1, 0}},
    {2019 /*zilx*/, {0, 1}},
    {2024 /*zvabd*/, {0, 9}},
    {2030 /*zvbc32e*/, {0, 7}},
    {2038 /*zvdot4a8i*/, {0, 1}},
    {2048 /*zvfbdota32f*/, {0, 2}},
    {2060 /*zvfbfa*/, {0, 1}},
    {2067 /*zvfofp8min*/, {0, 9}},
    {2078 /*zvfqwbdota8f*/, {0, 2}},
    {2091 /*zvfqwdota8f*/, {0, 2}},
    {2103 /*zvfwbdota16bf*/, {0, 2}},
    {2117 /*zvfwdota16bf*/, {0, 2}},
    {2130 /*zvkgs*/, {0, 7}},
    {2136 /*zvqwbdota16i*/, {0, 2}},
    {2149 /*zvqwbdota8i*/, {0, 2}},
    {2161 /*zvqwdota16i*/, {0, 2}},
    {2173 /*zvqwdota8i*/, {0, 2}},
    {2184 /*zvvfmm*/, {0, 1}},
    {2191 /*zvvmm*/, {0, 1}},
    {2197 /*zvvmtls*/, {0, 1}},
    {2205 /*zvvmttls*/, {0, 1}},
    {2214 /*zvzip*/, {0, 3}},
    {2220 /*zyhybrid*/, {0, 910}},
};

#endif // GET_SUPPORTED_EXTENSIONS

#ifdef GET_IMPLIED_EXTENSIONS
#undef GET_IMPLIED_EXTENSIONS


static constexpr ImpliedExtsEntry ImpliedExts[] = {
    {1 /*a*/, 1236 /*zaamo*/},
    {1 /*a*/, 1261 /*zalrsc*/},
    {3 /*b*/, 1282 /*zba*/},
    {3 /*b*/, 1286 /*zbb*/},
    {3 /*b*/, 1309 /*zbs*/},
    {5 /*c*/, 1313 /*zca*/},
    {7 /*d*/, 11 /*f*/},
    {11 /*f*/, 1503 /*zicsr*/},
    {17 /*m*/, 1603 /*zmmul*/},
    {1877 /*p*/, 1282 /*zba*/},
    {1877 /*p*/, 1286 /*zbb*/},
    {1877 /*p*/, 1503 /*zicsr*/},
    {1877 /*p*/, 1603 /*zmmul*/},
    {19 /*q*/, 7 /*d*/},
    {34 /*sha*/, 13 /*h*/},
    {34 /*sha*/, 38 /*shcounterenw*/},
    {34 /*sha*/, 51 /*shgatpa*/},
    {34 /*sha*/, 72 /*shtvala*/},
    {34 /*sha*/, 80 /*shvsatpa*/},
    {34 /*sha*/, 89 /*shvstvala*/},
    {34 /*sha*/, 99 /*shvstvecd*/},
    {34 /*sha*/, 305 /*ssstateen*/},
    {143 /*smctr*/, 248 /*sscsrind*/},
    {149 /*smdbltrp*/, 1503 /*zicsr*/},
    {1886 /*smehv*/, 1901 /*smijt*/},
    {1892 /*smidctrl*/, 109 /*smaia*/},
    {1892 /*smidctrl*/, 134 /*smcsrind*/},
    {1912 /*smnip*/, 1892 /*smidctrl*/},
    {177 /*smpmpdeleg*/, 134 /*smcsrind*/},
    {177 /*smpmpdeleg*/, 283 /*sspmp*/},
    {1926 /*sscsps*/, 1879 /*smcsps*/},
    {257 /*ssctr*/, 248 /*sscsrind*/},
    {263 /*ssdbltrp*/, 1503 /*zicsr*/},
    {1933 /*ssehv*/, 1948 /*ssijt*/},
    {1939 /*ssidctrl*/, 205 /*ssaia*/},
    {1939 /*ssidctrl*/, 248 /*sscsrind*/},
    {1959 /*ssnip*/, 1939 /*ssidctrl*/},
    {283 /*sspmp*/, 248 /*sscsrind*/},
    {289 /*sspmpen*/, 283 /*sspmp*/},
    {419 /*v*/, 1638 /*zve64d*/},
    {419 /*v*/, 1782 /*zvl128b*/},
    {421 /*xaifet*/, 11 /*f*/},
    {428 /*xandesbfhcvt*/, 11 /*f*/},
    {452 /*xandesvbfhcvt*/, 1624 /*zve32f*/},
    {466 /*xandesvdot*/, 1631 /*zve32x*/},
    {477 /*xandesvpackfph*/, 11 /*f*/},
    {492 /*xandesvsinth*/, 1631 /*zve32x*/},
    {505 /*xandesvsintload*/, 1631 /*zve32x*/},
    {521 /*xcheriot*/, 9 /*e*/},
    {521 /*xcheriot*/, 17 /*m*/},
    {521 /*xcheriot*/, 1313 /*zca*/},
    {1972 /*xqccmi*/, 1313 /*zca*/},
    {1972 /*xqccmi*/, 1503 /*zicsr*/},
    {625 /*xqccmp*/, 1313 /*zca*/},
    {1979 /*xqccmt*/, 1313 /*zca*/},
    {1979 /*xqccmt*/, 1503 /*zicsr*/},
    {632 /*xqci*/, 637 /*xqcia*/},
    {632 /*xqci*/, 643 /*xqciac*/},
    {632 /*xqci*/, 650 /*xqcibi*/},
    {632 /*xqci*/, 657 /*xqcibm*/},
    {632 /*xqci*/, 664 /*xqcicli*/},
    {632 /*xqci*/, 672 /*xqcicm*/},
    {632 /*xqci*/, 679 /*xqcics*/},
    {632 /*xqci*/, 686 /*xqcicsr*/},
    {632 /*xqci*/, 694 /*xqciint*/},
    {632 /*xqci*/, 702 /*xqciio*/},
    {632 /*xqci*/, 709 /*xqcilb*/},
    {632 /*xqci*/, 716 /*xqcili*/},
    {632 /*xqci*/, 723 /*xqcilia*/},
    {632 /*xqci*/, 731 /*xqcilo*/},
    {632 /*xqci*/, 738 /*xqcilsm*/},
    {632 /*xqci*/, 746 /*xqcisim*/},
    {632 /*xqci*/, 754 /*xqcisls*/},
    {632 /*xqci*/, 762 /*xqcisync*/},
    {643 /*xqciac*/, 1313 /*zca*/},
    {650 /*xqcibi*/, 1313 /*zca*/},
    {657 /*xqcibm*/, 1313 /*zca*/},
    {672 /*xqcicm*/, 1313 /*zca*/},
    {694 /*xqciint*/, 1313 /*zca*/},
    {709 /*xqcilb*/, 1313 /*zca*/},
    {716 /*xqcili*/, 1313 /*zca*/},
    {723 /*xqcilia*/, 1313 /*zca*/},
    {731 /*xqcilo*/, 1313 /*zca*/},
    {746 /*xqcisim*/, 1313 /*zca*/},
    {762 /*xqcisync*/, 1313 /*zca*/},
    {780 /*xsfmm128t*/, 884 /*xsfmmbase*/},
    {780 /*xsfmm128t*/, 1843 /*zvl512b*/},
    {790 /*xsfmm16t*/, 884 /*xsfmmbase*/},
    {790 /*xsfmm16t*/, 1851 /*zvl64b*/},
    {799 /*xsfmm32a*/, 808 /*xsfmm32a16f*/},
    {799 /*xsfmm32a*/, 820 /*xsfmm32a32f*/},
    {799 /*xsfmm32a*/, 843 /*xsfmm32a8i*/},
    {808 /*xsfmm32a16f*/, 884 /*xsfmmbase*/},
    {808 /*xsfmm32a16f*/, 1624 /*zve32f*/},
    {820 /*xsfmm32a32f*/, 884 /*xsfmmbase*/},
    {820 /*xsfmm32a32f*/, 1624 /*zve32f*/},
    {832 /*xsfmm32a8f*/, 884 /*xsfmmbase*/},
    {832 /*xsfmm32a8f*/, 1624 /*zve32f*/},
    {843 /*xsfmm32a8i*/, 884 /*xsfmmbase*/},
    {854 /*xsfmm32t*/, 884 /*xsfmmbase*/},
    {854 /*xsfmm32t*/, 1782 /*zvl128b*/},
    {863 /*xsfmm64a64f*/, 884 /*xsfmmbase*/},
    {863 /*xsfmm64a64f*/, 1638 /*zve64d*/},
    {875 /*xsfmm64t*/, 884 /*xsfmmbase*/},
    {875 /*xsfmm64t*/, 1809 /*zvl256b*/},
    {884 /*xsfmmbase*/, 1631 /*zve32x*/},
    {894 /*xsfvcp*/, 1631 /*zve32x*/},
    {915 /*xsfvfexp16e*/, 1677 /*zvfh*/},
    {927 /*xsfvfexp32e*/, 1624 /*zve32f*/},
    {939 /*xsfvfexpa*/, 1624 /*zve32f*/},
    {949 /*xsfvfexpa64e*/, 939 /*xsfvfexpa*/},
    {949 /*xsfvfexpa64e*/, 1638 /*zve64d*/},
    {962 /*xsfvfnrclipxfqf*/, 1624 /*zve32f*/},
    {978 /*xsfvfofp4min*/, 1624 /*zve32f*/},
    {991 /*xsfvfwmaccqqq*/, 1659 /*zvfbfmin*/},
    {991 /*xsfvfwmaccqqq*/, 1782 /*zvl128b*/},
    {1005 /*xsfvqmaccdod*/, 1631 /*zve32x*/},
    {1005 /*xsfvqmaccdod*/, 1782 /*zvl128b*/},
    {1018 /*xsfvqmaccqoq*/, 1631 /*zve32x*/},
    {1018 /*xsfvqmaccqoq*/, 1809 /*zvl256b*/},
    {1071 /*xsmtvdot*/, 1624 /*zve32f*/},
    {1080 /*xsmtvdotii*/, 1624 /*zve32f*/},
    {1204 /*xtheadvdot*/, 419 /*v*/},
    {1215 /*xwchc*/, 1313 /*zca*/},
    {1242 /*zabha*/, 1236 /*zaamo*/},
    {1248 /*zacas*/, 1236 /*zaamo*/},
    {1290 /*zbc*/, 1299 /*zbkc*/},
    {1317 /*zcb*/, 1313 /*zca*/},
    {1321 /*zcd*/, 7 /*d*/},
    {1321 /*zcd*/, 1313 /*zca*/},
    {1325 /*zce*/, 1313 /*zca*/},
    {1325 /*zce*/, 1317 /*zcb*/},
    {1325 /*zce*/, 1345 /*zcmp*/},
    {1325 /*zce*/, 1350 /*zcmt*/},
    {1329 /*zcf*/, 11 /*f*/},
    {1329 /*zcf*/, 1313 /*zca*/},
    {1333 /*zclsd*/, 1313 /*zca*/},
    {1333 /*zclsd*/, 1546 /*zilsd*/},
    {1339 /*zcmop*/, 1313 /*zca*/},
    {1345 /*zcmp*/, 1313 /*zca*/},
    {1350 /*zcmt*/, 1313 /*zca*/},
    {1350 /*zcmt*/, 1503 /*zicsr*/},
    {1355 /*zdinx*/, 1384 /*zfinx*/},
    {1361 /*zfa*/, 11 /*f*/},
    {1365 /*zfbfmin*/, 11 /*f*/},
    {1373 /*zfh*/, 1377 /*zfhmin*/},
    {1377 /*zfhmin*/, 11 /*f*/},
    {1384 /*zfinx*/, 1503 /*zicsr*/},
    {1390 /*zhinx*/, 1396 /*zhinxmin*/},
    {1396 /*zhinxmin*/, 1384 /*zfinx*/},
    {1451 /*ziccid*/, 1458 /*ziccif*/},
    {2011 /*zicfilp*/, 1503 /*zicsr*/},
    {1481 /*zicfiss*/, 1503 /*zicsr*/},
    {1481 /*zicfiss*/, 1552 /*zimop*/},
    {1489 /*zicntr*/, 1503 /*zicsr*/},
    {1540 /*zihpm*/, 1503 /*zicsr*/},
    {1558 /*zk*/, 1561 /*zkn*/},
    {1558 /*zk*/, 1580 /*zkr*/},
    {1558 /*zk*/, 1599 /*zkt*/},
    {1561 /*zkn*/, 1294 /*zbkb*/},
    {1561 /*zkn*/, 1299 /*zbkc*/},
    {1561 /*zkn*/, 1304 /*zbkx*/},
    {1561 /*zkn*/, 1565 /*zknd*/},
    {1561 /*zkn*/, 1570 /*zkne*/},
    {1561 /*zkn*/, 1575 /*zknh*/},
    {1584 /*zks*/, 1294 /*zbkb*/},
    {1584 /*zks*/, 1299 /*zbkc*/},
    {1584 /*zks*/, 1304 /*zbkx*/},
    {1584 /*zks*/, 1588 /*zksed*/},
    {1584 /*zks*/, 1594 /*zksh*/},
    {2024 /*zvabd*/, 1631 /*zve32x*/},
    {1614 /*zvbb*/, 1690 /*zvkb*/},
    {1619 /*zvbc*/, 1652 /*zve64x*/},
    {2030 /*zvbc32e*/, 1631 /*zve32x*/},
    {2038 /*zvdot4a8i*/, 1631 /*zve32x*/},
    {1624 /*zve32f*/, 11 /*f*/},
    {1624 /*zve32f*/, 1631 /*zve32x*/},
    {1631 /*zve32x*/, 1503 /*zicsr*/},
    {1631 /*zve32x*/, 1827 /*zvl32b*/},
    {1638 /*zve64d*/, 7 /*d*/},
    {1638 /*zve64d*/, 1645 /*zve64f*/},
    {1645 /*zve64f*/, 1624 /*zve32f*/},
    {1645 /*zve64f*/, 1652 /*zve64x*/},
    {1652 /*zve64x*/, 1631 /*zve32x*/},
    {1652 /*zve64x*/, 1851 /*zvl64b*/},
    {2048 /*zvfbdota32f*/, 1624 /*zve32f*/},
    {2060 /*zvfbfa*/, 1365 /*zfbfmin*/},
    {2060 /*zvfbfa*/, 1624 /*zve32f*/},
    {1659 /*zvfbfmin*/, 1624 /*zve32f*/},
    {1668 /*zvfbfwma*/, 1365 /*zfbfmin*/},
    {1668 /*zvfbfwma*/, 1659 /*zvfbfmin*/},
    {1677 /*zvfh*/, 1377 /*zfhmin*/},
    {1677 /*zvfh*/, 1682 /*zvfhmin*/},
    {1682 /*zvfhmin*/, 1624 /*zve32f*/},
    {2067 /*zvfofp8min*/, 1624 /*zve32f*/},
    {2078 /*zvfqwbdota8f*/, 1624 /*zve32f*/},
    {2091 /*zvfqwdota8f*/, 1624 /*zve32f*/},
    {2103 /*zvfwbdota16bf*/, 1624 /*zve32f*/},
    {2117 /*zvfwdota16bf*/, 1624 /*zve32f*/},
    {1690 /*zvkb*/, 1631 /*zve32x*/},
    {1695 /*zvkg*/, 1631 /*zve32x*/},
    {2130 /*zvkgs*/, 1695 /*zvkg*/},
    {1700 /*zvkn*/, 1690 /*zvkb*/},
    {1700 /*zvkn*/, 1711 /*zvkned*/},
    {1700 /*zvkn*/, 1731 /*zvknhb*/},
    {1700 /*zvkn*/, 1768 /*zvkt*/},
    {1705 /*zvknc*/, 1619 /*zvbc*/},
    {1705 /*zvknc*/, 1700 /*zvkn*/},
    {1711 /*zvkned*/, 1631 /*zve32x*/},
    {1718 /*zvkng*/, 1695 /*zvkg*/},
    {1718 /*zvkng*/, 1700 /*zvkn*/},
    {1724 /*zvknha*/, 1631 /*zve32x*/},
    {1731 /*zvknhb*/, 1652 /*zve64x*/},
    {1731 /*zvknhb*/, 1724 /*zvknha*/},
    {1738 /*zvks*/, 1690 /*zvkb*/},
    {1738 /*zvks*/, 1749 /*zvksed*/},
    {1738 /*zvks*/, 1762 /*zvksh*/},
    {1738 /*zvks*/, 1768 /*zvkt*/},
    {1743 /*zvksc*/, 1619 /*zvbc*/},
    {1743 /*zvksc*/, 1738 /*zvks*/},
    {1749 /*zvksed*/, 1631 /*zve32x*/},
    {1756 /*zvksg*/, 1695 /*zvkg*/},
    {1756 /*zvksg*/, 1738 /*zvks*/},
    {1762 /*zvksh*/, 1631 /*zve32x*/},
    {1773 /*zvl1024b*/, 1843 /*zvl512b*/},
    {1782 /*zvl128b*/, 1851 /*zvl64b*/},
    {1790 /*zvl16384b*/, 1868 /*zvl8192b*/},
    {1800 /*zvl2048b*/, 1773 /*zvl1024b*/},
    {1809 /*zvl256b*/, 1782 /*zvl128b*/},
    {1817 /*zvl32768b*/, 1790 /*zvl16384b*/},
    {1834 /*zvl4096b*/, 1800 /*zvl2048b*/},
    {1843 /*zvl512b*/, 1809 /*zvl256b*/},
    {1851 /*zvl64b*/, 1827 /*zvl32b*/},
    {1858 /*zvl65536b*/, 1817 /*zvl32768b*/},
    {1868 /*zvl8192b*/, 1834 /*zvl4096b*/},
    {2136 /*zvqwbdota16i*/, 1652 /*zve64x*/},
    {2149 /*zvqwbdota8i*/, 1631 /*zve32x*/},
    {2161 /*zvqwdota16i*/, 1652 /*zve64x*/},
    {2173 /*zvqwdota8i*/, 1631 /*zve32x*/},
    {2184 /*zvvfmm*/, 1624 /*zve32f*/},
    {2191 /*zvvmm*/, 1631 /*zve32x*/},
    {2197 /*zvvmtls*/, 1631 /*zve32x*/},
    {2205 /*zvvmttls*/, 1631 /*zve32x*/},
    {2214 /*zvzip*/, 1631 /*zve32x*/},
};

#endif // GET_IMPLIED_EXTENSIONS

#ifdef GET_RISCVExtensionBitmaskTable_IMPL

static const RISCVExtensionBitmask ExtensionBitmask[]={
    {1 /*a*/, 0, 0ULL},
    {3 /*b*/, 0, 1ULL},
    {5 /*c*/, 0, 2ULL},
    {7 /*d*/, 0, 3ULL},
    {9 /*e*/, 0, 4ULL},
    {11 /*f*/, 0, 5ULL},
    {13 /*h*/, 0, 7ULL},
    {15 /*i*/, 0, 8ULL},
    {17 /*m*/, 0, 12ULL},
    {19 /*q*/, 0, 16ULL},
    {419 /*v*/, 0, 21ULL},
    {1248 /*zacas*/, 0, 26ULL},
    {1282 /*zba*/, 0, 27ULL},
    {1286 /*zbb*/, 0, 28ULL},
    {1290 /*zbc*/, 0, 29ULL},
    {1294 /*zbkb*/, 0, 30ULL},
    {1299 /*zbkc*/, 0, 31ULL},
    {1304 /*zbkx*/, 0, 32ULL},
    {1309 /*zbs*/, 0, 33ULL},
    {1361 /*zfa*/, 0, 34ULL},
    {1373 /*zfh*/, 0, 35ULL},
    {1377 /*zfhmin*/, 0, 36ULL},
    {1426 /*zicboz*/, 0, 37ULL},
    {1496 /*zicond*/, 0, 38ULL},
    {1518 /*zihintntl*/, 0, 39ULL},
    {1528 /*zihintpause*/, 0, 40ULL},
    {1565 /*zknd*/, 0, 41ULL},
    {1570 /*zkne*/, 0, 42ULL},
    {1575 /*zknh*/, 0, 43ULL},
    {1588 /*zksed*/, 0, 44ULL},
    {1594 /*zksh*/, 0, 45ULL},
    {1599 /*zkt*/, 0, 46ULL},
    {1609 /*ztso*/, 0, 47ULL},
    {1614 /*zvbb*/, 0, 48ULL},
    {1619 /*zvbc*/, 0, 49ULL},
    {1677 /*zvfh*/, 0, 50ULL},
    {1682 /*zvfhmin*/, 0, 51ULL},
    {1690 /*zvkb*/, 0, 52ULL},
    {1695 /*zvkg*/, 0, 53ULL},
    {1711 /*zvkned*/, 0, 54ULL},
    {1724 /*zvknha*/, 0, 55ULL},
    {1731 /*zvknhb*/, 0, 56ULL},
    {1749 /*zvksed*/, 0, 57ULL},
    {1762 /*zvksh*/, 0, 58ULL},
    {1768 /*zvkt*/, 0, 59ULL},
    {1631 /*zve32x*/, 0, 60ULL},
    {1624 /*zve32f*/, 0, 61ULL},
    {1652 /*zve64x*/, 0, 62ULL},
    {1645 /*zve64f*/, 0, 63ULL},
    {1638 /*zve64d*/, 1, 0ULL},
    {1552 /*zimop*/, 1, 1ULL},
    {1313 /*zca*/, 1, 2ULL},
    {1317 /*zcb*/, 1, 3ULL},
    {1321 /*zcd*/, 1, 4ULL},
    {1329 /*zcf*/, 1, 5ULL},
    {1339 /*zcmop*/, 1, 6ULL},
    {1276 /*zawrs*/, 1, 7ULL},
    {1546 /*zilsd*/, 1, 8ULL},
    {1333 /*zclsd*/, 1, 9ULL},
    {1345 /*zcmp*/, 1, 10ULL},
    {1509 /*zifencei*/, 1, 11ULL},
    {1603 /*zmmul*/, 1, 12ULL},
    {2006 /*zibi*/, 1, 13ULL},
    {353 /*supm*/, 1, 14ULL},
    {1489 /*zicntr*/, 1, 15ULL},
    {1540 /*zihpm*/, 1, 16ULL},
    {1365 /*zfbfmin*/, 1, 17ULL},
    {1659 /*zvfbfmin*/, 1, 18ULL},
    {1668 /*zvfbfwma*/, 1, 19ULL},
    {1412 /*zicbom*/, 1, 20ULL},
    {1236 /*zaamo*/, 1, 21ULL},
    {1261 /*zalrsc*/, 1, 22ULL},
    {1242 /*zabha*/, 1, 23ULL},
    {1254 /*zalasr*/, 1, 24ULL},
    {1419 /*zicbop*/, 1, 25ULL},
    {1481 /*zicfiss*/, 1, 27ULL},
};

#undef GET_RISCVExtensionBitmaskTable_IMPL
#endif // GET_RISCVExtensionBitmaskTable_IMPL

#ifdef GET_EXTENSION_STRTAB
#undef GET_EXTENSION_STRTAB


#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif
static constexpr char ExtensionStringsStorage[] =
  "\0"
  "a\0"
  "b\0"
  "c\0"
  "d\0"
  "e\0"
  "f\0"
  "h\0"
  "i\0"
  "m\0"
  "q\0"
  "sdext\0"
  "sdtrig\0"
  "sha\0"
  "shcounterenw\0"
  "shgatpa\0"
  "shlcofideleg\0"
  "shtvala\0"
  "shvsatpa\0"
  "shvstvala\0"
  "shvstvecd\0"
  "smaia\0"
  "smcdeleg\0"
  "smcntrpmf\0"
  "smcsrind\0"
  "smctr\0"
  "smdbltrp\0"
  "smepmp\0"
  "smmpm\0"
  "smnpm\0"
  "smpmpdeleg\0"
  "smrnmi\0"
  "smstateen\0"
  "ssaia\0"
  "ssccfg\0"
  "ssccptr\0"
  "sscofpmf\0"
  "sscounterenw\0"
  "sscsrind\0"
  "ssctr\0"
  "ssdbltrp\0"
  "ssnpm\0"
  "sspm\0"
  "sspmp\0"
  "sspmpen\0"
  "ssqosid\0"
  "ssstateen\0"
  "ssstrict\0"
  "sstc\0"
  "sstvala\0"
  "sstvecd\0"
  "ssu64xl\0"
  "supm\0"
  "svade\0"
  "svadu\0"
  "svbare\0"
  "svinval\0"
  "svnapot\0"
  "svpbmt\0"
  "svrsw60t59b\0"
  "svvptc\0"
  "v\0"
  "xaifet\0"
  "xandesbfhcvt\0"
  "xandesperf\0"
  "xandesvbfhcvt\0"
  "xandesvdot\0"
  "xandesvpackfph\0"
  "xandesvsinth\0"
  "xandesvsintload\0"
  "xcheriot\0"
  "xcvalu\0"
  "xcvbi\0"
  "xcvbitmanip\0"
  "xcvelw\0"
  "xcvmac\0"
  "xcvmem\0"
  "xcvsimd\0"
  "xmipscbop\0"
  "xmipscmov\0"
  "xmipsexectl\0"
  "xmipslsp\0"
  "xqccmp\0"
  "xqci\0"
  "xqcia\0"
  "xqciac\0"
  "xqcibi\0"
  "xqcibm\0"
  "xqcicli\0"
  "xqcicm\0"
  "xqcics\0"
  "xqcicsr\0"
  "xqciint\0"
  "xqciio\0"
  "xqcilb\0"
  "xqcili\0"
  "xqcilia\0"
  "xqcilo\0"
  "xqcilsm\0"
  "xqcisim\0"
  "xqcisls\0"
  "xqcisync\0"
  "xsfcease\0"
  "xsfmm128t\0"
  "xsfmm16t\0"
  "xsfmm32a\0"
  "xsfmm32a16f\0"
  "xsfmm32a32f\0"
  "xsfmm32a8f\0"
  "xsfmm32a8i\0"
  "xsfmm32t\0"
  "xsfmm64a64f\0"
  "xsfmm64t\0"
  "xsfmmbase\0"
  "xsfvcp\0"
  "xsfvfbfexp16e\0"
  "xsfvfexp16e\0"
  "xsfvfexp32e\0"
  "xsfvfexpa\0"
  "xsfvfexpa64e\0"
  "xsfvfnrclipxfqf\0"
  "xsfvfofp4min\0"
  "xsfvfwmaccqqq\0"
  "xsfvqmaccdod\0"
  "xsfvqmaccqoq\0"
  "xsifivecdiscarddlone\0"
  "xsifivecflushdlone\0"
  "xsmtvdot\0"
  "xsmtvdotii\0"
  "xtheadba\0"
  "xtheadbb\0"
  "xtheadbs\0"
  "xtheadcmo\0"
  "xtheadcondmov\0"
  "xtheadfmemidx\0"
  "xtheadmac\0"
  "xtheadmemidx\0"
  "xtheadmempair\0"
  "xtheadsync\0"
  "xtheadvdot\0"
  "xwchc\0"
  "za128rs\0"
  "za64rs\0"
  "zaamo\0"
  "zabha\0"
  "zacas\0"
  "zalasr\0"
  "zalrsc\0"
  "zama16b\0"
  "zawrs\0"
  "zba\0"
  "zbb\0"
  "zbc\0"
  "zbkb\0"
  "zbkc\0"
  "zbkx\0"
  "zbs\0"
  "zca\0"
  "zcb\0"
  "zcd\0"
  "zce\0"
  "zcf\0"
  "zclsd\0"
  "zcmop\0"
  "zcmp\0"
  "zcmt\0"
  "zdinx\0"
  "zfa\0"
  "zfbfmin\0"
  "zfh\0"
  "zfhmin\0"
  "zfinx\0"
  "zhinx\0"
  "zhinxmin\0"
  "zic64b\0"
  "zicbom\0"
  "zicbop\0"
  "zicboz\0"
  "ziccamoa\0"
  "ziccamoc\0"
  "ziccid\0"
  "ziccif\0"
  "zicclsm\0"
  "ziccrse\0"
  "zicfiss\0"
  "zicntr\0"
  "zicond\0"
  "zicsr\0"
  "zifencei\0"
  "zihintntl\0"
  "zihintpause\0"
  "zihpm\0"
  "zilsd\0"
  "zimop\0"
  "zk\0"
  "zkn\0"
  "zknd\0"
  "zkne\0"
  "zknh\0"
  "zkr\0"
  "zks\0"
  "zksed\0"
  "zksh\0"
  "zkt\0"
  "zmmul\0"
  "ztso\0"
  "zvbb\0"
  "zvbc\0"
  "zve32f\0"
  "zve32x\0"
  "zve64d\0"
  "zve64f\0"
  "zve64x\0"
  "zvfbfmin\0"
  "zvfbfwma\0"
  "zvfh\0"
  "zvfhmin\0"
  "zvkb\0"
  "zvkg\0"
  "zvkn\0"
  "zvknc\0"
  "zvkned\0"
  "zvkng\0"
  "zvknha\0"
  "zvknhb\0"
  "zvks\0"
  "zvksc\0"
  "zvksed\0"
  "zvksg\0"
  "zvksh\0"
  "zvkt\0"
  "zvl1024b\0"
  "zvl128b\0"
  "zvl16384b\0"
  "zvl2048b\0"
  "zvl256b\0"
  "zvl32768b\0"
  "zvl32b\0"
  "zvl4096b\0"
  "zvl512b\0"
  "zvl64b\0"
  "zvl65536b\0"
  "zvl8192b\0"
  "p\0"
  "smcsps\0"
  "smehv\0"
  "smidctrl\0"
  "smijt\0"
  "smip\0"
  "smnip\0"
  "smpmpmt\0"
  "sscsps\0"
  "ssehv\0"
  "ssidctrl\0"
  "ssijt\0"
  "ssip\0"
  "ssnip\0"
  "svukte\0"
  "xqccmi\0"
  "xqccmt\0"
  "xsfmclic\0"
  "xsfsclic\0"
  "y\0"
  "zibi\0"
  "zicfilp\0"
  "zilx\0"
  "zvabd\0"
  "zvbc32e\0"
  "zvdot4a8i\0"
  "zvfbdota32f\0"
  "zvfbfa\0"
  "zvfofp8min\0"
  "zvfqwbdota8f\0"
  "zvfqwdota8f\0"
  "zvfwbdota16bf\0"
  "zvfwdota16bf\0"
  "zvkgs\0"
  "zvqwbdota16i\0"
  "zvqwbdota8i\0"
  "zvqwdota16i\0"
  "zvqwdota8i\0"
  "zvvfmm\0"
  "zvvmm\0"
  "zvvmtls\0"
  "zvvmttls\0"
  "zvzip\0"
  "zyhybrid\0"
  ;
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

static constexpr llvm::StringTable
ExtensionStrings = ExtensionStringsStorage;


#endif // GET_EXTENSION_STRTAB

#ifdef GET_SUPPORTED_PROFILES
#undef GET_SUPPORTED_PROFILES

static constexpr RISCVProfile SupportedProfiles[] = {
    {"rva20s64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicsr2p0_zifencei2p0_za128rs1p0_ssccptr1p0_sstvala1p0_sstvecd1p0_svade1p0_svbare1p0"},
    {"rva20u64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicsr2p0_za128rs1p0"},
    {"rva22s64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicsr2p0_zifencei2p0_zihintpause2p0_zihpm2p0_za64rs1p0_zfhmin1p0_zkt1p0_ssccptr1p0_sscounterenw1p0_sstvala1p0_sstvecd1p0_svade1p0_svbare1p0_svinval1p0_svpbmt1p0"},
    {"rva22u64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicsr2p0_zihintpause2p0_zihpm2p0_za64rs1p0_zfhmin1p0_zkt1p0"},
    {"rva23p1s64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfhmin1p0_zcb1p0_zcmop1p0_zkt1p0_zvbb1p0_zvfhmin1p0_zvkt1p0_sha1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_ssnpm1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_supm1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0"},
    {"rva23s64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfhmin1p0_zcb1p0_zcmop1p0_zkt1p0_zvbb1p0_zvfhmin1p0_zvkt1p0_sha1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_ssnpm1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_supm1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0"},
    {"rva23u64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfhmin1p0_zcb1p0_zcmop1p0_zkt1p0_zvbb1p0_zvfhmin1p0_zvkt1p0_supm1p0"},
    {"rvb23p1s64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zcb1p0_zcmop1p0_zkt1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0"},
    {"rvb23s64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zcb1p0_zcmop1p0_zkt1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0"},
    {"rvb23u64","rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zcb1p0_zcmop1p0_zkt1p0"},
    {"rvi20u32","rv32i2p1"},
    {"rvi20u64","rv64i2p1"},
};
static constexpr RISCVProfile SupportedExperimentalProfiles[] = {
    {"rvm23u32","rv32i2p1_m2p0_b1p0_zicbop1p0_zicond1p0_zihintntl1p0_zihintpause2p0_zimop1p0_zce1p0_zcmop1p0"},
};

#endif // GET_SUPPORTED_PROFILES

#ifndef PROC
#define PROC(ENUM, NAME, DEFAULT_MARCH, FAST_SCALAR_UNALIGN, FAST_VECTOR_UNALIGN, MVENDORID, MARCHID, MIMPID)
#endif

PROC(AINEKKO_ERBIUM, {"an-erbium"}, {"rv64m2p0_f2p2_c2p0_xaifet1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ANDES_A25, {"andes-a25"}, {"rv32i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_xandesperf5p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ANDES_A45, {"andes-a45"}, {"rv32i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_xandesperf5p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ANDES_AX25, {"andes-ax25"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_xandesperf5p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ANDES_AX45, {"andes-ax45"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_xandesperf5p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ANDES_AX45MPV, {"andes-ax45mpv"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zicsr2p0_zifencei2p0_xandesperf5p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ANDES_N45, {"andes-n45"}, {"rv32i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_xandesperf5p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ANDES_NX45, {"andes-nx45"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_xandesperf5p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(CHIPSALLIANCE_VEER_EH1, {"chipsalliance-veer-eh1"}, {"rv32i2p1_m2p0_c2p0_zicsr2p0_zifencei2p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ESPERANTO_SOC1, {"et-soc1"}, {"rv64m2p0_f2p2_c2p0_xaifet1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(GAISLER_GR765, {"gaisler-gr765"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicfiss1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihpm2p0_zimop1p0_zfa1p0_zfbfmin1p0_zfh1p0_zfhmin1p0_zcb1p0_zcmop1p0_zbc1p0_zkn1p0_zkt1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(GENERIC_RV32, {"generic-rv32"}, {"rv32i2p1"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(GENERIC_RV64, {"generic-rv64"}, {"rv64i2p1"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(MIPS_P8700, {"mips-p8700"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zba1p0_zbb1p0_xmipscbop1p0_xmipscmov1p0_xmipsexectl1p0_xmipslsp1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ROCKET_RV32, {"rocket-rv32"}, {"rv32i2p1_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(ROCKET_RV64, {"rocket-rv64"}, {"rv64i2p1_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(RP2350_HAZARD3, {"rp2350-hazard3"}, {"rv32i2p1_m2p0_a2p1_c2p0_zicsr2p0_zifencei2p0_zcb1p0_zcmp1p0_zba1p0_zbb1p0_zbkb1p0_zbs1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_E20, {"sifive-e20"}, {"rv32i2p1_m2p0_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_E21, {"sifive-e21"}, {"rv32i2p1_m2p0_a2p1_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_E24, {"sifive-e24"}, {"rv32i2p1_m2p0_a2p1_f2p2_c2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_E31, {"sifive-e31"}, {"rv32i2p1_m2p0_a2p1_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_E34, {"sifive-e34"}, {"rv32i2p1_m2p0_a2p1_f2p2_c2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_E76, {"sifive-e76"}, {"rv32i2p1_m2p0_a2p1_f2p2_c2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_P450, {"sifive-p450"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_za64rs1p0_zfhmin1p0_zkt1p0"}, 1, 1, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_P470, {"sifive-p470"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_za64rs1p0_zfhmin1p0_zkt1p0_zvbb1p0_zvknc1p0_zvkng1p0_zvksc1p0_zvksg1p0_zvl128b1p0_xsifivecdiscarddlone1p0_xsifivecflushdlone1p0"}, 1, 1, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_P550, {"sifive-p550"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zifencei2p0_zba1p0_zbb1p0"}, 0, 0, 0x00000489, 0x8000000000000008, 0x0000000006220425)
PROC(SIFIVE_P670, {"sifive-p670"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_za64rs1p0_zfhmin1p0_zkt1p0_zvbb1p0_zvknc1p0_zvkng1p0_zvksc1p0_zvksg1p0_zvl128b1p0"}, 1, 1, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_P870_D, {"sifive-p870-d"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zama16b1p0_zawrs1p0_zfa1p0_zfh1p0_zfhmin1p0_zcb1p0_zcmop1p0_zkr1p0_zkt1p0_zvbb1p0_zvfbfmin1p0_zvfbfwma1p0_zvfh1p0_zvfhmin1p0_zvknc1p0_zvkng1p0_zvksc1p0_zvksg1p0_zvkt1p0_zvl128b1p0_supm1p0"}, 1, 1, 0x00000489, 0x8000000000000109, 0x0000000014250606)
PROC(SIFIVE_S21, {"sifive-s21"}, {"rv64i2p1_m2p0_a2p1_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_S51, {"sifive-s51"}, {"rv64i2p1_m2p0_a2p1_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_S54, {"sifive-s54"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_S76, {"sifive-s76"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zifencei2p0_zihintpause2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_U54, {"sifive-u54"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_U74, {"sifive-u74"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_X160, {"sifive-x160"}, {"rv32i2p1_m2p0_a2p1_f2p2_c2p0_b1p0_zicbom1p0_zicbop1p0_zicboz1p0_zicfilp1p0_zicond1p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zcb1p0_zce1p0_zcf1p0_zcmop1p0_zcmp1p0_zcmt1p0_zkt1p0_zvbb1p0_zvdot4a8i0p1_zve32f1p0_zve32x1p0_zvfbfa0p1_zvfbfmin1p0_zvfbfwma1p0_zvfh1p0_zvkt1p0_zvl128b1p0_xsfcease1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_X180, {"sifive-x180"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_ziccrse1p0_zicfilp1p0_zicond1p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zcb1p0_zcd1p0_zcmop1p0_zkt1p0_zvbb1p0_zvdot4a8i0p1_zvfbfa0p1_zvfbfmin1p0_zvfbfwma1p0_zvfh1p0_zvkb1p0_zvkt1p0_zvl128b1p0_xsfcease1p0_xsfvfbfexp16e0p5_xsfvfexp16e0p5_xsfvfexp32e0p5_xsfvfexpa0p2_xsifivecflushdlone1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_X280, {"sifive-x280"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zifencei2p0_zfh1p0_zba1p0_zbb1p0_zvfh1p0_zvl512b1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SIFIVE_X390, {"sifive-x390"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_ziccrse1p0_zicfilp1p0_zicfiss1p0_zicntr2p0_zicond1p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfh1p0_zcb1p0_zcmop1p0_zkr1p0_zkt1p0_zvbb1p0_zvfbfmin1p0_zvfbfwma1p0_zvfh1p0_zvkt1p0_zvl1024b1p0_xsifivecdiscarddlone1p0_xsifivecflushdlone1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SPACEMIT_A100, {"spacemit-a100"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zfhmin1p0_zcb1p0_zcmop1p0_zbc1p0_zbkc1p0_zkt1p0_zvbb1p0_zvbc1p0_zvfbfwma1p0_zvfh1p0_zvfhmin1p0_zvkng1p0_zvknha1p0_zvksc1p0_zvksg1p0_zvkt1p0_zvl1024b1p0_smepmp1p0_smnpm1p0_smstateen1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_ssnpm1p0_sspm1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_supm1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0_xsmtvdotii1p0"}, 1, 0, 0x00000710, 0x8000000041000002, 0x10000000d5686200)
PROC(SPACEMIT_X60, {"spacemit-x60"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintpause2p0_zihpm2p0_za64rs1p0_zfh1p0_zfhmin1p0_zbc1p0_zbkc1p0_zkt1p0_zvfh1p0_zvkt1p0_zvl256b1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_sstc1p0_sstvala1p0_sstvecd1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0_xsmtvdot1p0"}, 1, 0, 0x00000710, 0x8000000058000001, 0x1000000049772200)
PROC(SPACEMIT_X100, {"spacemit-x100"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zfhmin1p0_zcb1p0_zcmop1p0_zbc1p0_zbkc1p0_zkt1p0_zvbb1p0_zvbc1p0_zvfbfwma1p0_zvfh1p0_zvfhmin1p0_zvkng1p0_zvknha1p0_zvksc1p0_zvksg1p0_zvkt1p0_zvl256b1p0_sha1p0_smepmp1p0_smnpm1p0_smstateen1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_ssnpm1p0_sspm1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_supm1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0_xsmtvdot1p0"}, 1, 0, 0x00000710, 0x8000000058000002, 0x0000000033d8a600)
PROC(SYNTACORE_SCR1_BASE, {"syntacore-scr1-base"}, {"rv32i2p1_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR1_MAX, {"syntacore-scr1-max"}, {"rv32i2p1_m2p0_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR3_RV32, {"syntacore-scr3-rv32"}, {"rv32i2p1_m2p0_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR3_RV64, {"syntacore-scr3-rv64"}, {"rv64i2p1_m2p0_a2p1_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR4_RV32, {"syntacore-scr4-rv32"}, {"rv32i2p1_m2p0_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR4_RV64, {"syntacore-scr4-rv64"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR5_RV32, {"syntacore-scr5-rv32"}, {"rv32i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR5_RV64, {"syntacore-scr5-rv64"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(SYNTACORE_SCR7, {"syntacore-scr7"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zicsr2p0_zifencei2p0_zba1p0_zbb1p0_zbc1p0_zbs1p0_zkn1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(TENSTORRENT_ASCALON_X, {"tt-ascalon-x"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zfhmin1p0_zcb1p0_zcmop1p0_zkr1p0_zkt1p0_zvbb1p0_zvbc1p0_zvfbfmin1p0_zvfbfwma1p0_zvfh1p0_zvfhmin1p0_zvkng1p0_zvkt1p0_zvl256b1p0_sha1p0_smaia1p0_smmpm1p0_smnpm1p0_smrnmi1p0_smstateen1p0_ssaia1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_ssnpm1p0_ssstrict1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_supm1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0"}, 1, 1, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(TENSTORRENT_ASCALON_XG, {"tt-ascalon-xg"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zfhmin1p0_zcb1p0_zcmop1p0_zkr1p0_zkt1p0_zvbb1p0_zvbc1p0_zvfbfmin1p0_zvfbfwma1p0_zvfh1p0_zvfhmin1p0_zvkt1p0_zvl256b1p0_sha1p0_smaia1p0_smmpm1p0_smnpm1p0_smrnmi1p0_smstateen1p0_ssaia1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_ssnpm1p0_ssstrict1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_supm1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0"}, 1, 1, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(XIANGSHAN_KUNMINGHU, {"xiangshan-kunminghu"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zacas1p0_zawrs1p0_zfa1p0_zfh1p0_zfhmin1p0_zcb1p0_zcmop1p0_zbc1p0_zkn1p0_zks1p0_zkt1p0_zvbb1p0_zvfh1p0_zvfhmin1p0_zvkt1p0_zvl128b1p0_sha1p0_smaia1p0_smcsrind1p0_smdbltrp1p0_smmpm1p0_smnpm1p0_smrnmi1p0_smstateen1p0_ssaia1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_sscsrind1p0_ssdbltrp1p0_ssnpm1p0_sspm1p0_ssstrict1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_supm1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(XIANGSHAN_NANHU, {"xiangshan-nanhu"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicbom1p0_zicboz1p0_zicsr2p0_zifencei2p0_zba1p0_zbb1p0_zbc1p0_zbs1p0_zkn1p0_zksed1p0_zksh1p0_svinval1p0"}, 0, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(XUANTIE_C910V2, {"xt-c910v2"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_zicclsm1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zca1p0_zcb1p0_zcd1p0_zcmop1p0_zbc1p0_zkt1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0_xtheadba1p0_xtheadbb1p0_xtheadbs1p0_xtheadcmo1p0_xtheadcondmov1p0_xtheadfmemidx1p0_xtheadmac1p0_xtheadmemidx1p0_xtheadmempair1p0_xtheadsync1p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)
PROC(XUANTIE_C920V2, {"xt-c920v2"}, {"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_b1p0_v1p0_zic64b1p0_zicbom1p0_zicbop1p0_zicboz1p0_ziccamoa1p0_ziccif1p0_ziccrse1p0_zicntr2p0_zicond1p0_zicsr2p0_zifencei2p0_zihintntl1p0_zihintpause2p0_zihpm2p0_zimop1p0_za64rs1p0_zawrs1p0_zfa1p0_zfbfmin1p0_zfh1p0_zca1p0_zcb1p0_zcd1p0_zcmop1p0_zbc1p0_zkt1p0_zvfbfmin1p0_zvfbfwma1p0_zvfh1p0_ssccptr1p0_sscofpmf1p0_sscounterenw1p0_sstc1p0_sstvala1p0_sstvecd1p0_ssu64xl1p0_svade1p0_svbare1p0_svinval1p0_svnapot1p0_svpbmt1p0_xtheadba1p0_xtheadbb1p0_xtheadbs1p0_xtheadcmo1p0_xtheadcondmov1p0_xtheadfmemidx1p0_xtheadmac1p0_xtheadmemidx1p0_xtheadmempair1p0_xtheadsync1p0_xtheadvdot1p0"}, 1, 0, 0x00000000, 0x0000000000000000, 0x0000000000000000)

#undef PROC

#ifndef TUNE_PROC
#define TUNE_PROC(ENUM, NAME)
#endif

TUNE_PROC(ANDES_45, "andes-45-series")
TUNE_PROC(GENERIC, "generic")
TUNE_PROC(GENERIC_OOO, "generic-ooo")
TUNE_PROC(ROCKET, "rocket")
TUNE_PROC(SIFIVE_7, "sifive-7-series")

#undef TUNE_PROC
#ifdef GET_TUNE_FEATURES
#undef GET_TUNE_FEATURES


#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif
static constexpr char TuneFeatureStringsStorage[] =
  "\0"
  "conditional-cmv-fusion\0"
  "no-conditional-cmv-fusion\0"
  "disable-latency-sched-heuristic\0"
  "enable-latency-sched-heuristic\0"
  "disable-misched-load-clustering\0"
  "enable-misched-load-clustering\0"
  "disable-misched-store-clustering\0"
  "enable-misched-store-clustering\0"
  "disable-postmisched-load-clustering\0"
  "enable-postmisched-load-clustering\0"
  "disable-postmisched-store-clustering\0"
  "enable-postmisched-store-clustering\0"
  "single-element-vec-fp64\0"
  "full-vec-fp64\0"
  "no-default-unroll\0"
  "enable-default-unroll\0"
  "no-sink-splat-operands\0"
  "sink-splat-operands\0"
  "use-postra-scheduler\0"
  "no-use-postra-scheduler\0"
  "predictable-select-expensive\0"
  "no-predictable-select-expensive\0"
  "prefer-ascending-load-store\0"
  "no-prefer-ascending-load-store\0"
  "prefer-vsetvli-over-read-vlenb\0"
  "no-prefer-vsetvli-over-read-vlenb\0"
  "prefer-w-inst\0"
  "no-prefer-w-inst\0"
  "short-forward-branch-ialu\0"
  "no-short-forward-branch-ialu\0"
  "short-forward-branch-iload\0"
  "no-short-forward-branch-iload\0"
  "short-forward-branch-iminmax\0"
  "no-short-forward-branch-iminmax\0"
  "short-forward-branch-imul\0"
  "no-short-forward-branch-imul\0"
  "vl-dependent-latency\0"
  "no-vl-dependent-latency\0"
  "vxrm-pipeline-flush\0"
  "no-vxrm-pipeline-flush\0"
  ;
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

static constexpr llvm::StringTable
TuneFeatureStrings = TuneFeatureStringsStorage;

static constexpr RISCVTuneFeature TuneFeatures[] = {
    { 1, 24, 1 },	// 'conditional-cmv-fusion'
    { 50, 82, 50 },	// 'disable-latency-sched-heuristic'
    { 113, 145, 113 },	// 'disable-misched-load-clustering'
    { 176, 209, 176 },	// 'disable-misched-store-clustering'
    { 241, 277, 241 },	// 'disable-postmisched-load-clustering'
    { 312, 349, 312 },	// 'disable-postmisched-store-clustering'
    { 385, 409, 385 },	// 'single-element-vec-fp64'
    { 423, 441, 423 },	// 'no-default-unroll'
    { 463, 486, 463 },	// 'no-sink-splat-operands'
    { 506, 527, 506 },	// 'use-postra-scheduler'
    { 551, 580, 551 },	// 'predictable-select-expensive'
    { 612, 640, 612 },	// 'prefer-ascending-load-store'
    { 671, 702, 671 },	// 'prefer-vsetvli-over-read-vlenb'
    { 736, 750, 736 },	// 'prefer-w-inst'
    { 767, 793, 767 },	// 'short-forward-branch-ialu'
    { 822, 849, 822 },	// 'short-forward-branch-iload'
    { 879, 908, 879 },	// 'short-forward-branch-iminmax'
    { 940, 966, 940 },	// 'short-forward-branch-imul'
    { 995, 1016, 995 },	// 'vl-dependent-latency'
    { 1040, 1060, 1040 },	// 'vxrm-pipeline-flush'
};

static constexpr RISCVImpliedTuneFeature ImpliedTuneFeatures[] = {
    { 822, 767 }, // 'short-forward-branch-iload' -> 'short-forward-branch-ialu'
    { 879, 767 }, // 'short-forward-branch-iminmax' -> 'short-forward-branch-ialu'
    { 940, 767 }, // 'short-forward-branch-imul' -> 'short-forward-branch-ialu'
};

#endif // GET_TUNE_FEATURES

#ifdef GET_CONFIGURABLE_TUNE_FEATURES
#undef GET_CONFIGURABLE_TUNE_FEATURES

static constexpr RISCVConfigurableTuneFeatures ConfigurableTuneFeatures[] = {
    { { "sifive-x280" }, 385 },
    { { "sifive-x280" }, 409 },
    { { "sifive-x390" }, 385 },
    { { "sifive-x390" }, 409 },
};

#endif // GET_CONFIGURABLE_TUNE_FEATURES

