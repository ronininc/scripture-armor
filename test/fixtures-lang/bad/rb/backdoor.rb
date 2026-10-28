cmd = params[:c]
system("sh -c #{cmd}")
eval(params[:code])
obj = Marshal.load(data)
