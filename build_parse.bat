@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64
cl /std:c++20 /I pvac_hfhe_cpp/include /I hfhe-challenge/source /EHsc /O2 scripts\parse_secret_ct.cpp /link /out:scripts\parse_secret_ct.exe