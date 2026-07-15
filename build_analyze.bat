@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x64
cl /std:c++20 /I pvac_hfhe_cpp/include /EHsc /O2 scripts\analyze_secret_ct.cpp /link /out:scripts\analyze_secret_ct.exe